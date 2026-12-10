--[[
	State persistence for openuf.

	Reads and writes /etc/openuf/state.json (configurable via M._state_file).

	Load invariant: EVERY field save() writes must be listed in FIELDS below.
	save() encodes the whole table, load() copies back only what it recognises
	-- so a field added by a caller and not added here is written to disk,
	looks persisted in the file, and comes back nil on the next start. Ten of
	them had accumulated that way, and the failures were all silent:
	  • the per-port VLAN reversibility ledger -- so unticking Port VLAN
	    after any restart restored nothing and left openUF's config for good;
	  • led_enabled, so the controller's Manage > LED toggle forgot itself on
	    every reboot while the controller went on believing it took;
	  • locating, so a Locate could never be cleaned up by a later start;
	  • ip_mode, whose only reader guards "am I reverting my OWN static
	    config", so across a restart a genuine static->DHCP push did nothing;
	  • mac, read by M.run as prev_mac and compared against the live one --
	    the entire IDENTITY MAC CHANGED diagnostic was unreachable, since its
	    only producer returned nil every time.
	The type is checked on the way in: state.json is not a trusted input (an
	operator edits it, syswrapper writes it), and a wrong type reaching, say,
	blocked_stas would crash the daemon at startup rather than at parse.

	Security invariant: if adopted == false, authkey is always reset to the
	default key on load, regardless of what the file contains. This prevents a
	stale key from blocking adoption after a reset.
]]--

local cjson = require("cjson")

local M = {}

-- Default adoption key (pre-shared, well-known across all UniFi firmware)
M.DEFAULT_KEY = "ba86f2bbe107c7c57eb5f2690775c712"

-- Override this in tests to point at a temp file
M._state_file = "/etc/openuf/state.json"

-- Inform URL used when state.json does not carry one -- a first boot, or the
-- state after a factory reset. The inform_url option (UCI) overrides this at
-- startup (see inform.lua's entry point).
M.DEFAULT_INFORM_URL = "http://unifi:8080/inform"

local function defaults()
	return {
		authkey                  = M.DEFAULT_KEY,
		adopted                  = false,
		cfgversion               = "",
		inform_url               = M.DEFAULT_INFORM_URL,
		use_gcm                  = false,
		upgrade_requested_version = "",
		upgrade_requested_url     = "",
		blocked_stas             = {},
	}
end

-- Every persisted field and the type it must have on the way in. Fields with
-- an entry in defaults() above always come back (with the default when the
-- file is missing or the type is wrong); the rest come back only when the file
-- carries them, which is the "never pushed / never set" signal their readers
-- test for -- st.led_enabled ~= nil, st.ip_mode == "static", and so on. Adding
-- a field to state means adding it here; see the header.
M.FIELDS = {
	authkey                   = "string",
	adopted                   = "boolean",
	cfgversion                = "string",
	inform_url                = "string",
	use_gcm                   = "boolean",
	upgrade_requested_version = "string",
	upgrade_requested_url     = "string",
	blocked_stas              = "table",
	-- Lock to Access Point: the clients the controller denies here because
	-- they are locked to another AP (sorted, lowercase; the macacl lock2ap
	-- entries of the last WiFi push). The sibling exchange announces it.
	lock2ap                   = "table",
	-- SNMP Monitoring (openwrt/snmp.lua): openUF rewrote /etc/config/snmpd
	-- (the original is in /etc/openuf/snmpd.orig), a SHA-256 of the push it
	-- applied (never the community or password), and whether snmpd was
	-- enabled before, so SNMP off restores and an unchanged push restarts
	-- nothing.
	snmp_owned                = "boolean",
	snmp_applied              = "string",
	snmp_was_enabled          = "boolean",
	-- Identity, re-derived at startup by inform's _populate_net_info. Kept
	-- here so the PREVIOUS run's values are still readable at that moment:
	-- M.run compares the loaded mac against the live one to catch a layout
	-- change that silently re-identifies an adopted device.
	mac                       = "string",
	ip                        = "string",
	hostname                  = "string",
	netmask                   = "string",
	-- Controller-pushed IP settings. ip_mode is the "was I static before?"
	-- guard on the DHCP path, which must not flush a working lease just
	-- because a steady-state push reaffirmed DHCP.
	ip_mode                   = "string",
	static_ip                 = "string",
	static_netmask            = "string",
	static_gateway            = "string",
	static_dns                = "table",
	-- Live kernel state, not UCI, so it is reapplied from here at startup the
	-- way the blocked-client rules are. What the LEDs were doing before openUF
	-- touched them is not kept here: it only holds until the next reboot, so
	-- it lives in tmpfs (led.lua). led_scheme marks a device whose LEDs were
	-- once driven by the single-LED scheme and have been handed back (2).
	led_enabled               = "boolean",
	locating                  = "boolean",
	led_scheme                = "number",
	-- The per-port VLAN reversibility ledger: br-lan's port list exactly as
	-- the board shipped it, before per-port VLAN moved any socket out of it.
	-- Without it restore() has nothing to put back and the board keeps
	-- openUF's VLAN config forever.
	dsa_brlan_ports           = "table",
	-- netmodel.lua (vlan_filtering backend). pending is the rollback window
	-- of the last applied network plan -- it must survive a restart, or a
	-- plan that strands the AP right before a reboot is never rolled back.
	-- failed remembers the fingerprint of a plan that lost the controller so
	-- the same push is not applied again; parked lists interfaces a takeover
	-- disabled because their socket became a bridge port.
	netmodel_pending          = "table",
	netmodel_applied          = "string",
	netmodel_failed           = "string",
	netmodel_failed_logged    = "string",
	netmodel_parked           = "table",
	-- The controller's STUN service (mgmt_cfg stun_url), for the wake-up
	-- channel in stun.lua. Pushed with every mgmt_cfg, kept across restarts
	-- so the channel is up before the first push after a reboot.
	stun_url                  = "string",
	-- The catalogue firmware version learned from the controller's own
	-- `upgrade` commands, reported instead of the identity's (upgrade.lua).
	fw_version                = "string",
	-- The controller's ebtables.* hardening intent ({bpdu, tagdrop, ifnames}),
	-- so the nft rules l2guard builds from it come back after a reboot.
	l2guard                   = "table",
	-- The controller's guest-network restrictions (unifi/guest.lua's spec
	-- plus the VAP netdevs), so guestguard's nft table comes back after a
	-- reboot.
	guest                     = "table",
	-- Guest portal: the WLANs that need it ({wlanconf_id = true}, from the
	-- last full system_cfg) and the guests the controller authorized
	-- ({mac = epoch s}, from authorize-guest). Only carried by pushes and
	-- one-shot cmds, so both have to outlive a restart.
	guest_wlans               = "table",
	guest_authorized          = "table",
	-- The walled garden's domain half, resolved: {allowed = {name = {ip, ...}},
	-- restricted = {...}}. A restart rebuilds the guest table from the last
	-- good answers instead of waiting on DNS, and a name that stops resolving
	-- keeps the addresses it had (openwrt/walledgarden.lua).
	guest_wg_ips              = "table",
	-- Per-client WiFi Speed Limits from rate-update ({mac = {up=, down=}}
	-- kbps, -1 = none), one association each (inform._shaper_resync).
	sta_rates                 = "table",
	-- mgmt_cfg selfrun_guest_mode: "pass" lets guests through while the
	-- controller is unreachable, "off" takes the guest WLANs down.
	guest_selfrun             = "string",
	-- The guest VAP netdevs selfrun_guest_mode=off took down, until they
	-- are back on the air (also after a restart in between).
	guest_vaps_down           = "table",
	-- Reported as guest_token while the portal is enforced (32 hex).
	guest_token               = "string",
	-- Interfaces netmodel deleted when it took the network over (own_config).
	netmodel_removed          = "table",
	-- inform.lua _reprovision_on_settings_change: the provisioning-relevant
	-- settings at the last start, so a change asks for a fresh push.
	provision_sig             = "string",
	-- cfgversion_effective: the last config this device applied without an
	-- error, and the one-push retry bookkeeping (see inform.lua).
	cfgversion_effective      = "string",
	cfg_retry                 = "table",
	-- Airtime Fairness (atf.mode, airtime.lua): a debugfs flag, back on after
	-- a reboot, so it is reapplied from here at startup.
	atf_enabled               = "boolean",
	-- The wireless uplink (openwrt/backhaul.lua): the uplink in use
	-- ("wired" | "wireless"), so a restart neither flaps the radio nor
	-- writes a station that is up as disabled; the wired socket the gateway
	-- was last seen behind, whose link the policy watches; and the parent the
	-- controller's last push named (mesh.serial1), "" for none -- a device
	-- that boots straight onto the air with a matching cfgversion gets no push.
	backhaul_mode             = "string",
	backhaul_wired_port       = "string",
	backhaul_parent           = "string",
}

-- Load state from disk. Missing file returns defaults. Applies security
-- invariant: resets authkey if adopted == false.
function M.load()
	local f = io.open(M._state_file, "r")
	if not f then
		return defaults()
	end
	local raw = f:read("*a")
	f:close()

	local ok, tbl = pcall(cjson.decode, raw)
	if not ok or type(tbl) ~= "table" then
		-- Falling back to defaults means the device comes up UNADOPTED with
		-- the well-known key -- the right call for a garbage file, but it must
		-- not be silent: from the controller's side that is indistinguishable
		-- from a factory reset. An EMPTY file is normal (install.sh
		-- --bootstrap-adopt pre-creates one) and says nothing.
		if raw:match("%S") then
			io.stderr:write("state: " .. M._state_file .. " is not valid JSON -- "
				.. "starting from defaults; the device will appear unadopted\n")
		end
		return defaults()
	end

	local st = defaults()
	for field, want in pairs(M.FIELDS) do
		if type(tbl[field]) == want then st[field] = tbl[field] end
	end

	-- blocked_stas is a list, but a cjson build that tags decoded objects
	-- (the lab image's) saves `{}` plus an append as {"1":mac}, which
	-- reloads with a string key that ipairs never sees -- every block gone
	-- after a restart. Rebuild it as a plain array, in key order.
	local entries = {}
	for k, v in pairs(st.blocked_stas) do
		if type(v) == "string" and tonumber(k) then
			entries[#entries + 1] = {tonumber(k), v}
		end
	end
	table.sort(entries, function(a, b) return a[1] < b[1] end)
	st.blocked_stas = {}
	for i, e in ipairs(entries) do st.blocked_stas[i] = e[2] end

	-- Security invariant: never use a custom key when not adopted
	if not st.adopted then
		st.authkey = M.DEFAULT_KEY
	end

	return st
end

-- Save state to disk. Creates the parent directory only if the first write
-- fails (avoids shelling out to `mkdir -p` on every heartbeat, since the
-- directory almost always already exists).
--
-- Written to a sibling temp file and renamed into place. rename(2) is atomic
-- within a filesystem, so a power cut or a full overlay mid-write leaves
-- either the old file or the new one and never a truncated one. That matters
-- more here than for most files: load() reads unparseable JSON as "start from
-- defaults", which resets the authkey and clears `adopted` -- so an in-place
-- write interrupted at the wrong moment cost the adoption outright.
-- A side effect worth knowing: the bootstrap account now needs write
-- permission on the DIRECTORY, not on the previous file.
--
-- The write and the close are checked: on a full overlay the write fails
-- (or, buffered, only the close does), and renaming that empty or short
-- temp file over a good state.json would lose the adoption just the same.
-- The temp name carries the process id, because syswrapper.lua (set-adopt,
-- over SSH) saves through this same module while the daemon runs.
-- M.last_written is the text this process last wrote, so the daemon can
-- tell its own save from an external one (inform._reload_if_changed).
--
-- The file holds the authkey, so it is not left at the umask's 0644: the
-- EMPTY temp file is restricted before the body goes in, and the rename
-- carries that mode over. One fork per save; saves follow controller events,
-- not the heartbeat. Not a umask on the whole daemon: hostapd reads files the
-- daemon writes (the macvlan accept files next to this one).
M._open = io.open
M._execute = os.execute
M.last_written = nil

-- nil: state.json is owner-only (0600). A group name: 0660 with that group,
-- for the SSH adoption account (openuf.init's adopt_account), which runs
-- syswrapper set-adopt as a non-root member of group "openuf" and must read
-- the file before rewriting it. inform.lua and syswrapper set it from the
-- ssh_adopt option.
M.share_group = nil
M.SHARE_GROUP = "openuf"

-- chmod 600 first, so a failed chgrp leaves the file owner-only, never wider.
local function restrict(path)
	local q = "'" .. path .. "'"
	local cmd = "chmod 600 " .. q
	local g = M.share_group
	if type(g) == "string" and g:find("^[%w_%-]+$") then
		cmd = cmd .. " && chgrp " .. g .. " " .. q .. " && chmod 660 " .. q
	end
	local r = M._execute(cmd .. " 2>/dev/null")
	return r == true or r == 0
end

local pid_cache
local function pid()
	if pid_cache then return pid_cache end
	local f = io.open("/proc/self/stat", "r")
	local p = f and (f:read("*l") or ""):match("^(%d+)")
	if f then f:close() end
	-- No procfs (a dev box): the address of a fresh table is unique per
	-- process just as well.
	pid_cache = p or tostring({}):match("0x(%x+)") or tostring(os.time())
	return pid_cache
end

function M.save(st)
	local text = cjson.encode(st)
	local tmp = M._state_file .. ".tmp." .. pid()
	local f = M._open(tmp, "w")
	if not f then
		local dir = M._state_file:match("^(.*)/[^/]+$")
		if dir then os.execute("mkdir -p '" .. dir .. "'") end
		f = M._open(tmp, "w")
		if not f then
			error("state.save: cannot write to " .. tmp)
		end
	end
	if not restrict(tmp) then
		io.stderr:write("state: cannot restrict the mode of " .. tmp .. "\n")
	end
	local wrote, werr = f:write(text)
	local closed, cerr = f:close()
	if not wrote or not closed then
		os.remove(tmp)
		error("state.save: cannot write " .. tmp .. ": " .. tostring(werr or cerr))
	end
	local ok, err = os.rename(tmp, M._state_file)
	if not ok then
		os.remove(tmp)
		error("state.save: cannot replace " .. M._state_file .. ": " .. tostring(err))
	end
	M.last_written = text
end

-- Reset state to defaults and persist immediately.
function M.reset()
	local st = defaults()
	M.save(st)
	return st
end

return M
