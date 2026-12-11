-- Tests for src/inform.lua (TNBU binary packet framing).
-- Run from project root: lua tests/run_tests.lua

OPENUF_TEST_MODE = true

local crypto = dofile("src/unifi/crypto.lua")
local state  = dofile("src/state.lua")
local inform = dofile("src/inform.lua")
-- No test runs the host's nft or writes its /tmp/dhcp.leases (hosthints.lua).
inform._hosthints = nil
local cjson  = require("cjson")
-- The same instance inform.lua loaded (package.loaded): its sweep jobs.
local provision = require("openwrt.provision")

-- Runs every queued sweep to its end, a chunk per pretend heartbeat, past
-- the chunk gap each time. Returns how many chunks ran.
-- Airtime Scan's home-channel pause between per-channel scans: not in tests.
inform._pause = function() end

local function drain_sweeps()
	local n = 0
	while #inform._scan_jobs > 0 and n < 50 do
		provision.sweep_tick(inform, 1000000 + n * 100)
		n = n + 1
	end
	inform._scan_next_chunk = 0
	return n
end

-- The address: the test box has no eth1, and a heartbeat with no address
-- sends no inform. The address tests swap the real one back in.
local real_read_ip = inform._read_ip
inform._read_ip = function() return "192.0.2.10" end

-- Redirect state file to /tmp so handle_response tests don't need /etc/openuf
inform._state._state_file = "/tmp/openuf_test_inform.json"
-- ...and the bootstrap account's lock state away from the host's /etc/shadow:
-- unreadable means "unknown, act anyway", so every passwd command is issued.
inform.SHADOW_FILE = "/nonexistent/openuf-test-shadow"

-- Stub firewall by default so tests don't shell out to real nft/hostapd_cli;
-- individual block-sta/unblock-sta tests below override this to capture calls.
inform._firewall = {
	reconcile = function() end,
	deauth = function() end,
	deny_sync = function() return false end,
}
-- Likewise l2guard's table and the controller's cron block, which a factory
-- reset tears down: the parsers stay real, the rebuild does nothing, and no
-- test touches the host's crontab.
inform._l2guard = setmetatable({reconcile = function() return 0 end}, {__index = inform._l2guard})
inform._guestguard = setmetatable({reconcile = function() return false end}, {__index = inform._guestguard})
inform._sysconf = setmetatable({apply_cron = function() return false end}, {__index = inform._sysconf})
-- And mac80211's airtime_flags, which a reset puts back to the kernel default:
-- the atf parser stays real, no test writes the host's debugfs.
inform._airtime = setmetatable({set_enabled = function() return 0, 0 end}, {__index = inform._airtime})

-- Deterministic IV for the TEST FILE's own crypto instance -- affects only
-- tests that call crypto.* directly (e.g. the zlib round-trip). inform's
-- packet paths use inform._crypto, a SEPARATE instance: tests that need a
-- pinned IV inside build_packet must stub inform._crypto._random_bytes
-- (see "different authkeys produce different ciphertext").
local FIXED_IV = string.rep("\0", 16)
crypto._random_bytes = function(n) return string.rep("\0", n) end

-- Minimal state for packet building
-- inform._led replaced by a recorder: calls as {fn, args...}. `baseline`
-- is what load_baseline answers. Returns the calls and a restore function.
local function led_recorder(baseline)
	local calls, orig = {}, inform._led
	local function rec(name, ret)
		return function(...) calls[#calls + 1] = {name, ...}; return ret end
	end
	inform._led = {
		set_enabled = rec("set_enabled", true), locate_start = rec("locate_start", true),
		locate_stop = rec("locate_stop", true), reassert = rec("reassert", 0),
		restore_status_leds = rec("restore_status_leds"), repoint = rec("repoint"),
		load_baseline = function() return baseline end,
	}
	return calls, function() inform._led = orig end
end

-- Every hostapd BSS of a two-radio, three-SSID box, one of them with a VLAN netdev.
local function bss_mock()
	return {
		ap_ifnames = function()
			return {"phy0-ap0", "phy0-ap1", "phy0-ap1.10", "phy1-ap0"}
		end,
		bss_ifname = function(n) if n == "phy0-ap1.10" then return "phy0-ap1" end return n end,
	}
end

local function sample_state(overrides)
	local st = {
		authkey    = state.DEFAULT_KEY,
		adopted    = false,
		cfgversion = "",
		inform_url = "http://10.0.0.1:8080/inform",
		mac        = "aa:bb:cc:dd:ee:ff",
		ip         = "192.168.1.100",
		hostname   = "testap",
	}
	if overrides then
		for k, v in pairs(overrides) do st[k] = v end
	end
	return st
end

-- Fresh ucihelper instance wired to an in-memory mock UCI cursor, for
-- parse -> apply_config integration tests (same mock shape as
-- test_ucihelper.lua's, including option-level delete and cursor:get).
-- Returns the ucihelper module and the backing db table.
local function new_apply_env()
	local ucihelper = dofile("src/openwrt/ucihelper.lua")
	local db = {}
	local section_order = {}
	local cursor = {}
	function cursor:set(config, section, a, b)
		-- libuci accepts only [A-Za-z0-9_] in a section name, and enforces it
		-- SILENTLY: set() returns true, commit() returns true, and the section
		-- is discarded before it ever reaches /etc/config. A permissive mock
		-- therefore hides the one bug this can cause -- and did: wlan_add's
		-- sanitizer kept "-", so every SSID with a hyphen provisioned nothing
		-- while every test passed. Fail loudly here instead.
		if not tostring(section):match("^[%w_]+$") then
			error("mock uci: invalid section name '" .. tostring(section)
				.. "' -- libuci would silently discard this", 2)
		end
		db[config] = db[config] or {}
		if not db[config][section] then
			db[config][section] = {[".name"] = section}
			section_order[config] = section_order[config] or {}
			section_order[config][#section_order[config] + 1] = section
		end
		if b == nil then db[config][section][".type"] = a
		elseif type(b) == "table" then
			-- Real libuci stringifies list elements; mirror it (see
			-- test_ucihelper.lua's mock for the rationale).
			local list = {}
			for i, v in ipairs(b) do list[i] = tostring(v) end
			db[config][section][a] = list
		else db[config][section][a] = b end
	end
	function cursor:foreach(config, stype, fn)
		for _, name in ipairs(section_order[config] or {}) do
			local s = db[config][name]
			if s and s[".type"] == stype then fn(s) end
		end
	end
	function cursor:delete(config, section, option)
		if option ~= nil then
			if db[config] and db[config][section] then
				db[config][section][option] = nil
			end
			return
		end
		if db[config] then db[config][section] = nil end
		if section_order[config] then
			for i, name in ipairs(section_order[config]) do
				if name == section then table.remove(section_order[config], i); break end
			end
		end
	end
	function cursor:get(config, section, option)
		local s = db[config] and db[config][section]
		return s and s[option]
	end
	function cursor:commit() end

	ucihelper._uci       = {cursor = function() return cursor end}
	ucihelper._popen     = function() return "" end
	ucihelper._read_file = function() return nil end
	ucihelper._run_cmd   = function() return true end
	-- The wifi-device sections a real /etc/config/wireless always has. Radio
	-- config is refused for a radio with no section (writing one would create
	-- a phantom radio no driver backs), and the controller's radio names are
	-- echoes of phynames openUF read out of UCI in the first place -- so an
	-- apply-path environment without radios is a state hardware never reaches.
	cursor:set("wireless", "radio0", "wifi-device")
	cursor:set("wireless", "radio1", "wifi-device")
	return ucihelper, db
end

-- Capture what fn() writes to stderr, restoring the real handle afterwards.
-- Drive _parse_wifi_system_cfg with a known set of per-band PHY capabilities.
-- Without this every ieee_mode test would silently exercise only the
-- hardware-unknown fallback and prove nothing about the upgrade.
-- `caps` is {ng = "HE", na = "EHT", ...}, the string "any" for a stub that
-- answers the same PHY for every band it is asked about (so a test cannot
-- pass merely because the lookup key missed), or nil for "hardware unknown"
-- -- which is what the dev machine really is, there being no `iw` here.
local function with_best_phy(caps, fn)
	-- Swapped wholesale rather than patched: other tests in this file leave
	-- inform._ucihelper nil behind them, which is also the shape the parser
	-- has to survive.
	local orig = inform._ucihelper
	inform._ucihelper = {best_phy = function(band)
		if caps == "any" then return "EHT" end
		return caps and caps[band] or nil
	end}
	local ok, out = pcall(fn)
	inform._ucihelper = orig
	if not ok then error(out, 2) end
	return out
end

-- The IP Settings apply (netmodel.apply_addressing) recorded instead of run:
-- calls[i] = {iface, spec, current_ip}.
local function with_addressing(fn, outcome)
	local calls = {}
	local orig = inform._netmodel
	inform._netmodel = setmetatable({apply_addressing = function(_, _, iface, spec, cur)
		calls[#calls + 1] = {iface = iface, spec = spec, cur = cur}
		return outcome ~= "unchanged", outcome or "applied"
	end}, {__index = orig})
	local ok, err = pcall(fn, calls)
	inform._netmodel = orig
	if not ok then error(err, 0) end
	return calls
end

local function with_stderr(fn)
	local buf = {}
	local real = io.stderr
	io.stderr = {write = function(_, s) buf[#buf + 1] = s end}
	local ok, err = pcall(fn)
	io.stderr = real
	if not ok then error(err, 0) end
	return table.concat(buf)
end

local MAGIC = "TNBU"

-- Parse header fields from a raw TNBU packet for assertions
local function parse_header(raw)
	local function u32(s, off)
		local b1,b2,b3,b4 = string.byte(s, off, off+3)
		return ((b1 or 0)*16777216) + ((b2 or 0)*65536) + ((b3 or 0)*256) + (b4 or 0)
	end
	local function u16(s, off)
		local hi, lo = string.byte(s, off, off+1)
		return (hi or 0)*256 + (lo or 0)
	end
	return {
		magic        = raw:sub(1, 4),
		pkt_version  = u32(raw, 5),
		mac          = raw:sub(9, 14),
		flags        = u16(raw, 15),
		iv           = raw:sub(17, 32),
		data_version = u32(raw, 33),
		payload_len  = u32(raw, 37),
		payload      = raw:sub(41),
	}
end

return {
	{
		name = "inform packet: magic is TNBU",
		fn = function()
			local st = sample_state()
			local pkt = inform.build_packet('{"_type":"state"}', st)
			local h = parse_header(pkt)
			assert_eq(h.magic, MAGIC, "magic bytes")
		end
	},
	{
		name = "inform packet: packet version is 1",
		fn = function()
			local pkt = inform.build_packet('{"_type":"state"}', sample_state())
			local h = parse_header(pkt)
			assert_eq(h.pkt_version, 1, "packet version")
		end
	},
	{
		name = "inform packet: data version is 1",
		fn = function()
			local pkt = inform.build_packet('{"_type":"state"}', sample_state())
			local h = parse_header(pkt)
			assert_eq(h.data_version, 1, "data version")
		end
	},
	{
		name = "inform packet: MAC bytes match state.mac",
		fn = function()
			local st = sample_state({mac = "aa:bb:cc:dd:ee:ff"})
			local pkt = inform.build_packet('{"_type":"state"}', st)
			local h = parse_header(pkt)
			assert_eq(string.byte(h.mac, 1), 0xaa, "MAC byte 1")
			assert_eq(string.byte(h.mac, 2), 0xbb, "MAC byte 2")
			assert_eq(string.byte(h.mac, 3), 0xcc, "MAC byte 3")
			assert_eq(string.byte(h.mac, 4), 0xdd, "MAC byte 4")
			assert_eq(string.byte(h.mac, 5), 0xee, "MAC byte 5")
			assert_eq(string.byte(h.mac, 6), 0xff, "MAC byte 6")
		end
	},
	{
		name = "inform packet: CBC flag 0x01 is set",
		fn = function()
			local pkt = inform.build_packet('{"_type":"state"}', sample_state())
			local h = parse_header(pkt)
			assert_true(h.flags % 2 ~= 0, "encrypted flag set")
		end
	},
	{
		name = "inform packet: IV field is 16 bytes in packet",
		fn = function()
			local pkt = inform.build_packet('{"_type":"state"}', sample_state())
			local h = parse_header(pkt)
			assert_eq(#h.iv, 16, "IV length in packet")
		end
	},
	{
		name = "inform packet: payload length field matches actual payload bytes",
		fn = function()
			local pkt = inform.build_packet('{"_type":"state"}', sample_state())
			local h = parse_header(pkt)
			assert_eq(h.payload_len, #h.payload, "payload_len matches actual payload")
		end
	},
	{
		name = "inform packet: total packet length is header (40) + payload",
		fn = function()
			local json = '{"_type":"state"}'
			local pkt = inform.build_packet(json, sample_state())
			local h = parse_header(pkt)
			assert_eq(#pkt, 40 + h.payload_len, "total length = 40 + payload_len")
		end
	},
	{
		name = "inform packet: round-trip build + parse returns original JSON",
		fn = function()
			local json = '{"_type":"state","x":42}'
			local st = sample_state()
			local pkt = inform.build_packet(json, st)
			local recovered, _ = inform.parse_packet(pkt, st)
			-- parse_packet unpads PKCS7 exactly, so the round-trip is
			-- byte-identical -- pin it. (A substring check here would pass
			-- for any implementation returning garbage around the payload.)
			assert_eq(recovered, json, "round-trip is byte-identical")
		end
	},
	{
		name = "inform packet: parse raises error on wrong magic",
		fn = function()
			local st = sample_state()
			local pkt = inform.build_packet('{"_type":"state"}', st)
			-- Corrupt the magic
			local corrupted = "XXXX" .. pkt:sub(5)
			assert_error(function()
				inform.parse_packet(corrupted, st)
			end, "bad magic raises error")
		end
	},
	{
		name = "inform packet: parse raises error on short packet",
		fn = function()
			assert_error(function()
				inform.parse_packet("TNBU\0\0\0", sample_state())
			end, "short packet raises error")
		end
	},
	{
		name = "inform packet: parse refuses another version and a payload of the wrong size",
		fn = function()
			-- The firmware's data_decrypt checks (U7LR 6.8.2): the version,
			-- and a payload exactly as long as the header says. A longer body
			-- used to be cut to the header's length and taken.
			local st = sample_state()
			local pkt = inform.build_packet('{"_type":"noop"}', st)
			assert_eq(inform.parse_packet(pkt, st), '{"_type":"noop"}', "the packet as built parses")
			local v2 = pkt:sub(1, 4) .. string.char(0, 0, 0, 2) .. pkt:sub(9)
			local ok, err = pcall(inform.parse_packet, v2, st)
			assert_false(ok, "version 2 raises")
			assert_true(tostring(err):find("version 2", 1, true) ~= nil, "and says why: " .. tostring(err))
			ok, err = pcall(inform.parse_packet, pkt .. "x", st)
			assert_false(ok, "one byte past the header's length raises")
			assert_true(tostring(err):find("the header says", 1, true) ~= nil, "and says why: " .. tostring(err))
			ok = pcall(inform.parse_packet, pkt:sub(1, -2), st)
			assert_false(ok, "one byte short raises")
		end
	},
	{
		name = "inform packet: the answer must come in the mode the inform went out in",
		fn = function()
			-- A stand-in GCM backend: the tag is 16 bytes of "T", the
			-- ciphertext the plaintext.
			local real = inform._crypto
			inform._crypto = setmetatable({
				aes_gcm_encrypt = function(_, _, pt) return pt, string.rep("T", 16) end,
				aes_gcm_decrypt = function(_, _, ct, tag)
					assert(tag == string.rep("T", 16), "bad tag")
					return ct
				end,
			}, {__index = real})
			local ok, err = pcall(function()
				local json = '{"_type":"noop"}'
				local gst = sample_state({use_gcm = true})
				local cst = sample_state({use_gcm = false})
				local gpkt = inform.build_packet(json, gst)
				local cpkt = inform.build_packet(json, cst)
				assert_eq(inform.parse_packet(gpkt, gst), json, "GCM answer to a GCM inform")
				assert_eq(inform.parse_packet(cpkt, cst), json, "CBC answer to a CBC inform")
				local ok1, e1 = pcall(inform.parse_packet, cpkt, gst)
				assert_false(ok1, "a CBC answer while GCM is on is refused")
				assert_true(tostring(e1):find("CBC response to a GCM inform", 1, true) ~= nil, tostring(e1))
				local ok2, e2 = pcall(inform.parse_packet, gpkt, cst)
				assert_false(ok2, "a GCM answer while GCM is off is refused")
				assert_true(tostring(e2):find("GCM response to a CBC inform", 1, true) ~= nil, tostring(e2))
				-- A GCM payload shorter than its tag.
				local short = gpkt:sub(1, 36) .. string.char(0, 0, 0, 15) .. gpkt:sub(41, 55)
				local ok3, e3 = pcall(inform.parse_packet, short, gst)
				assert_false(ok3, "a GCM payload under 16 bytes raises")
				assert_true(tostring(e3):find("no room for its tag", 1, true) ~= nil, tostring(e3))
			end)
			inform._crypto = real
			if not ok then error(err, 0) end
		end
	},
	{
		name = "inform packet: a name that is not a netdev name, or not a MAC, never reaches a shell",
		fn = function()
			local util = require("openwrt.util")
			assert_false(util.valid_ifname("-f"), "leading dash: read as an option")
			assert_false(util.valid_ifname("--help"), "long option")
			assert_true(util.valid_ifname("br-lan"), "a dash inside is fine")
			assert_false(util.valid_ifname("."), "dot")
			assert_false(util.valid_ifname(".."), "dot dot: walks out of /sys/class/net")
			assert_true(util.valid_ifname("..a"), "dots with a name are a name")

			local orig_popen = io.popen
			local ran = {}
			io.popen = function(cmd) ran[#ran + 1] = cmd; return nil end
			local uh = require("openwrt.ucihelper")
			local orig_run = uh._run_cmd
			uh._run_cmd = function(cmd) ran[#ran + 1] = cmd; return "" end
			local ok, err = pcall(function()
				assert_false(inform._station_on("wlan0;reboot", "00:00:5e:00:53:01"), "station: bad ifname")
				assert_false(inform._station_on("wlan0", "00:00:5e:00:53:01 x"), "station: bad mac")
				assert_false(uh.kick_station("-i", "00:00:5e:00:53:01"), "kick: option-like ifname")
				assert_false(uh.kick_station("wlan0", "00:00:5e:00:53:01;reboot"), "kick: bad mac")
				local r, why = require("openwrt.dfsreset").reset_radio(0, {channel = "100"}, "x`id`", {})
				assert_nil(r, "dfs-reset: bad ifname")
				assert_eq(why, "not an interface name", "and says why")
			end)
			io.popen, uh._run_cmd = orig_popen, orig_run
			if not ok then error(err, 0) end
			assert_eq(#ran, 0, "no command ran: " .. table.concat(ran, " | "))
		end
	},
	{
		name = "inform packet: different authkeys produce different ciphertext",
		fn = function()
			-- The IV must be pinned via inform's OWN crypto instance
			-- (inform._crypto): the file-top _random_bytes stub lives on the
			-- test file's separate crypto dofile and never reaches
			-- build_packet. Before this seam existed, the two packets always
			-- differed merely because each got a fresh random IV -- a
			-- hardcoded key inside build_packet passed this test.
			local orig_rand = inform._crypto._random_bytes
			inform._crypto._random_bytes = function(n) return string.rep("\0", n) end
			local json = '{"_type":"state"}'
			local st1 = sample_state({authkey = state.DEFAULT_KEY})
			local st2 = sample_state({authkey = "ffffffffffffffffffffffffffffffff"})
			local ok, err = pcall(function()
				local pkt1 = inform.build_packet(json, st1)
				local pkt2 = inform.build_packet(json, st2)
				assert_eq(pkt1:sub(1, 40), pkt2:sub(1, 40),
					"identical headers (incl. the pinned IV) -- only the key can differ")
				assert_neq(pkt1:sub(41), pkt2:sub(41),
					"ciphertexts differ with different keys under an identical IV")
			end)
			inform._crypto._random_bytes = orig_rand
			if not ok then error(err, 0) end
		end
	},
	{
		name = "inform packet: handle_response noop returns false",
		fn = function()
			local st = sample_state()
			local result = inform.handle_response('{"_type":"noop"}', st)
			assert_false(result, "noop returns false")
		end
	},
	{
		name = "inform packet: handle_response setparam updates inform_url from key=value string",
		fn = function()
			local st = sample_state()
			-- Real controller sends mgmt_cfg as newline-delimited key=value string.
			-- Use \\n so the Lua literal contains \n (JSON newline escape).
			local resp = '{"_type":"setparam","mgmt_cfg":"inform_url=http://1.2.3.4:8080/inform\\nuse_aes_gcm=false\\ncfgversion=2\\n"}'
			inform.handle_response(resp, st)
			assert_contains(st.inform_url, "1.2.3.4", "inform_url updated from inform_url")
		end
	},
	{
		name = "inform packet: a setparam inform_url that is not http(s) is refused and logged",
		fn = function()
			-- Taken, it would end the inform loop for good: the working URL is
			-- gone and nothing can post to the new one.
			local st = sample_state()
			local orig_url = st.inform_url
			for _, bad in ipairs({"ftp://192.0.2.4/inform", "192.0.2.4:8080/inform",
			                      "http://", "stun://192.0.2.4:3478/"}) do
				local out = with_stderr(function()
					inform.handle_response('{"_type":"setparam","mgmt_cfg":"inform_url='
						.. bad .. '\\n"}', st)
				end)
				assert_eq(st.inform_url, orig_url, bad .. " leaves the URL alone")
				assert_true(out:find("refusing inform_url", 1, true) ~= nil, bad .. " is logged")
			end
			inform.handle_response('{"_type":"setparam","mgmt_cfg":"inform_url=https://192.0.2.4:8443/inform\\n"}', st)
			assert_eq(st.inform_url, "https://192.0.2.4:8443/inform", "https is taken")
		end
	},
	{
		name = "inform packet: handle_response setparam does NOT update inform_url from mgmt_url",
		fn = function()
			-- Confirmed live against a real controller (2026-07-14): mgmt_url is
			-- the web UI deep link (https://host:8443/manage/site/default), not
			-- an inform endpoint -- conflating the two broke the device's own
			-- inform loop on the very next routine setparam cycle after adoption.
			local st = sample_state()
			local orig_url = st.inform_url
			local resp = '{"_type":"setparam","mgmt_cfg":"mgmt_url=https://1.2.3.4:8443/manage/site/default\\nuse_aes_gcm=false\\n"}'
			inform.handle_response(resp, st)
			assert_eq(st.inform_url, orig_url, "inform_url unchanged by mgmt_url")
		end
	},
	{
		name = "inform packet: handle_response setparam applies authkey and adopts when not yet adopted",
		fn = function()
			-- Real L3 adoption has no SSH step at all -- the controller delivers
			-- the new key via mgmt_cfg.authkey instead (confirmed against
			-- amd989/unifi-gateway and live testing; see PROTOCOL-VALIDATION.md).
			local st = sample_state({adopted = false})
			local resp = '{"_type":"setparam","mgmt_cfg":"mgmt_url=http://x:8080/inform\\nauthkey=deadbeefdeadbeefdeadbeefdeadbeef\\n"}'
			local result = inform.handle_response(resp, st)
			assert_eq(st.authkey, "deadbeefdeadbeefdeadbeefdeadbeef", "authkey updated from mgmt_cfg")
			assert_true(st.adopted, "adopted set to true")
			assert_true(result, "re-inform triggered immediately with the new key")
		end
	},
	{
		name = "inform packet: handle_response setparam ignores authkey once already adopted",
		fn = function()
			-- Once adopted, only SSH set-adopt may rotate the key -- matches
			-- real L2 hardware behavior and preserves the original security
			-- invariant for already-adopted devices.
			local st = sample_state({adopted = true})
			local orig_key = st.authkey
			local resp = '{"_type":"setparam","mgmt_cfg":"mgmt_url=http://x:8080/inform\\nauthkey=deadbeefdeadbeefdeadbeefdeadbeef\\n"}'
			inform.handle_response(resp, st)
			assert_eq(st.authkey, orig_key, "authkey NOT updated via setparam once adopted")
		end
	},
	{
		name = "inform packet: handle_response setparam ignores malformed authkey",
		fn = function()
			local st = sample_state({adopted = false})
			local orig_key = st.authkey
			local resp = '{"_type":"setparam","mgmt_cfg":"mgmt_url=http://x:8080/inform\\nauthkey=not-32-hex-chars\\n"}'
			inform.handle_response(resp, st)
			assert_eq(st.authkey, orig_key, "malformed authkey rejected, key unchanged")
			assert_false(st.adopted, "not marked adopted on malformed authkey")
		end
	},
	{
		name = "inform packet: handle_response setparam sets use_gcm from mgmt_cfg",
		fn = function()
			local st = sample_state()
			assert_false(st.use_gcm or false, "use_gcm starts false")
			local resp = '{"_type":"setparam","mgmt_cfg":"mgmt_url=http://x:8080/inform\\nuse_aes_gcm=true\\n"}'
			inform.handle_response(resp, st)
			assert_true(st.use_gcm, "use_gcm set to true from mgmt_cfg")
		end
	},
	{
		name = "inform packet: led_enabled switches all of the board's LEDs",
		fn = function()
			local calls, done = led_recorder()
			local ok, err = pcall(function()
				local st = sample_state()
				local cfg = {led = "power:blue"}
				local resp = '{"_type":"setparam","mgmt_cfg":"mgmt_url=http://x:8080/inform\\nled_enabled=false\\n"}'
				inform.handle_response(resp, st, cfg)
				assert_false(st.led_enabled, "led_enabled set to false from mgmt_cfg")
				assert_eq(calls[1][1], "set_enabled", "the board-wide switch")
				assert_false(calls[1][2], "off")
				assert_nil(calls[1][3], "no LED spared: nothing is locating")

				st.locating = true
				resp = '{"_type":"setparam","mgmt_cfg":"mgmt_url=http://x:8080/inform\\nled_enabled=true\\n"}'
				inform.handle_response(resp, st, cfg)
				assert_true(st.led_enabled, "led_enabled set to true")
				assert_true(calls[2][2], "on")
				assert_eq(calls[2][3], "power:blue", "the blinking status LED is left to Locate")
			end)
			done()
			if not ok then error(err, 0) end
		end
	},
	{
		name = "inform packet: handle_response system_cfg atf.mode drives airtime and st.atf_enabled",
		fn = function()
			-- Captured on 10.4.57 2026-09-27 with wifi_caps 0x2C claimed and
			-- the device's atf_enabled switched off over REST.
			local calls = {}
			local orig = inform._airtime.set_enabled
			inform._airtime.set_enabled = function(on) calls[#calls + 1] = on; return 2, 2 end
			local function push(st, sys_cfg)
				local resp = ('{"_type":"setparam","system_cfg":"%s"}'):format(sys_cfg:gsub("\n", "\\n"))
				inform.handle_response(resp, st, {net = {lan_cpueth = "eth0"}})
			end
			local ok, err = pcall(function()
				local st = sample_state()
				push(st, "mgmt.x=1\n# airtime fairness\natf.status=enabled\natf.mode=disabled\n")
				assert_eq(#calls, 1, "one airtime write")
				assert_eq(calls[1], false, "switched off")
				assert_eq(st.atf_enabled, false, "persisted as false, not nil")
				push(st, "atf.status=enabled\natf.mode=enabled\n")
				assert_true(calls[2], "switched back on")
				assert_true(st.atf_enabled, "persisted as true")
				-- A push without the block leaves the setting alone.
				push(st, "mgmt.x=1\n")
				assert_eq(#calls, 2, "no write without an atf block")
				assert_true(st.atf_enabled, "setting kept")
			end)
			inform._airtime.set_enabled = orig
			if not ok then error(err, 0) end
		end
	},
	{
		name = "inform packet: startup reapplies a pushed ATF setting, never an unpushed one",
		fn = function()
			-- debugfs resets to on at reboot, and a matching cfgversion
			-- means the controller does not push again.
			local calls = {}
			local orig = inform._airtime.set_enabled
			inform._airtime.set_enabled = function(on) calls[#calls + 1] = on end
			local r_off = inform._reapply_airtime(sample_state({atf_enabled = false}))
			local r_nil = inform._reapply_airtime(sample_state())
			inform._airtime.set_enabled = orig
			assert_true(r_off, "reapplied")
			assert_eq(#calls, 1, "exactly one write")
			assert_eq(calls[1], false, "the stored off")
			assert_false(r_nil, "never pushed: the board's default stays")
		end
	},
	{
		name = "inform packet: handle_response derives band_steering_active from vap_table.no2ghz_oui and drives usteer",
		fn = function()
			local st = sample_state()
			local captured_enabled, captured_cfg
			local orig = inform._usteer.set_enabled
			inform._usteer.set_enabled = function(enabled, cfg)
				captured_enabled, captured_cfg = enabled, cfg
			end
			local applied_opts
			inform._ucihelper = {
				apply_config = function(_, _, opts) applied_opts = opts end,
			}
			local cfg = {net = {lan_cpueth = "eth0"}}
			local sys_cfg = "aaa.1.ssid=openuf-test\naaa.1.wpa=2\n"
				.. "wireless.1.ssid=openuf-test\nwireless.1.parent=radio0\nwireless.1.no2ghz_oui=enabled\n"
			local resp = ('{"_type":"setparam","system_cfg":"%s"}'):format(sys_cfg:gsub("\n", "\\n"))
			inform.handle_response(resp, st, cfg)
			inform._usteer.set_enabled = orig
			inform._ucihelper = nil
			assert_true(captured_enabled, "usteer.set_enabled(true, ...) called -- a vap has no2ghz_oui enabled")
			assert_eq(captured_cfg, cfg, "cfg passed through to usteer.set_enabled")
			assert_true(applied_opts.band_steering_active, "band_steering_active threaded through to apply_config")
		end
	},
	{
		name = "inform packet: handle_response derives band_steering_active=false when no vap has no2ghz_oui",
		fn = function()
			local st = sample_state()
			local captured_enabled
			local orig = inform._usteer.set_enabled
			inform._usteer.set_enabled = function(enabled) captured_enabled = enabled end
			local applied_opts
			inform._ucihelper = {
				apply_config = function(_, _, opts) applied_opts = opts end,
			}
			local sys_cfg = "aaa.1.ssid=openuf-test\naaa.1.wpa=2\n"
				.. "wireless.1.ssid=openuf-test\nwireless.1.parent=radio0\n"
			local resp = ('{"_type":"setparam","system_cfg":"%s"}'):format(sys_cfg:gsub("\n", "\\n"))
			inform.handle_response(resp, st, {net = {lan_cpueth = "eth0"}})
			inform._usteer.set_enabled = orig
			inform._ucihelper = nil
			assert_false(captured_enabled, "usteer.set_enabled(false, ...) called -- no vap has no2ghz_oui")
			assert_false(applied_opts.band_steering_active, "band_steering_active false")
		end
	},
	{
		name = "inform packet: handle_response setparam applies static IP from system_cfg",
		fn = function()
			local st = sample_state()
			local cfg = {net = {lan_cpueth = "eth0"}}
			-- Real captured shape (PROTOCOL-VALIDATION.md): system_cfg is a
			-- flat OpenWrt-UCI-style blob, separate from mgmt_cfg. Static is
			-- signalled by the ABSENCE of dhcpc.1.* keys, not an explicit flag.
			local resp = '{"_type":"setparam","system_cfg":"netconf.1.ip=172.19.0.50\\n'
				.. 'netconf.1.netmask=255.255.255.0\\nroute.1.gateway=172.19.0.1\\n"}'
			local calls = with_addressing(function() inform.handle_response(resp, st, cfg) end)
			assert_eq(st.ip_mode, "static", "ip_mode recorded as static")
			assert_eq(st.static_ip, "172.19.0.50", "static_ip recorded")
			assert_eq(st.static_gateway, "172.19.0.1", "static_gateway recorded")
			assert_eq(st.ip, "172.19.0.50", "st.ip synced to the new static address")
			assert_eq(#calls, 1, "one addressing apply")
			assert_eq(calls[1].iface, "lan", "on the management interface, not on lan_cpueth")
			assert_eq(calls[1].spec.static.ip, "172.19.0.50", "the address")
			assert_eq(calls[1].spec.static.netmask, "255.255.255.0", "the netmask")
			assert_eq(calls[1].spec.static.gateway, "172.19.0.1", "the gateway")
			local c2 = with_addressing(function()
				inform.handle_response(resp, sample_state(), {net = {lan_cpueth = "lan1", lan_name = "mgmt"}})
			end)
			assert_eq(c2[1].iface, "mgmt", "the board's lan_name when it has one")
		end
	},
	{
		-- Found in the validation lab 2026-09-10: usteer raised partway through
		-- handle_response, the AP moved to its pushed static address, and
		-- state.json never learned about it. _tick pcalls handle_response by
		-- design, so the error cost one log line -- but the startup reapply
		-- reads exactly these fields, so the address was unrecoverable after a
		-- reboot. The record has to be written as soon as the interface is
		-- changed, not after another 350 lines of shelling out.
		name = "inform packet: handle_response persists IP settings before the WiFi pass can raise",
		fn = function()
			local st = sample_state()
			local saved = nil
			local orig_save, orig_nm = inform._state.save, inform._netmodel
			local orig_uci = inform._ucihelper
			inform._netmodel = setmetatable({apply_addressing = function() return true, "applied" end},
				{__index = orig_nm})
			inform._state.save = function(t)
				-- snapshot, so a later save cannot mask an earlier omission
				saved = {ip_mode = t.ip_mode, static_ip = t.static_ip,
					static_netmask = t.static_netmask, static_gateway = t.static_gateway}
			end
			-- Everything after the IP branch blows up, the way usteer did.
			-- Injected rather than inherited: apply_config is pcall'd by its
			-- caller, and usteer only raised on its own where no `uci` module
			-- was installed -- so on a host with one (the validation image
			-- ships a mock) nothing raised and this test failed for the
			-- wrong reason.
			local orig_usteer = inform._usteer
			inform._usteer = {set_enabled = function() error("boom: usteer raised") end}
			inform._ucihelper = setmetatable({
				begin_pass = function() end, end_pass = function() end,
				apply_config = function() error("boom: anything downstream can raise") end,
			}, {__index = orig_uci})

			local cfg = {net = {lan_cpueth = "eth0"}, config = {}}
			local resp = '{"_type":"setparam","system_cfg":"netconf.1.ip=172.19.0.50\\n'
				.. 'netconf.1.netmask=255.255.255.0\\nroute.1.gateway=172.19.0.1\\n'
				.. 'aaa.1.ssid=x\\nwireless.1.ssid=x\\nwireless.1.parent=radio0\\n"}'
			local ok = pcall(inform.handle_response, resp, st, cfg)

			inform._state.save, inform._netmodel = orig_save, orig_nm
			inform._ucihelper = orig_uci
			inform._usteer = orig_usteer

			assert_false(ok, "the downstream failure really did raise")
			assert_true(saved ~= nil, "state was saved anyway, before the raise")
			assert_eq(saved.ip_mode, "static", "ip_mode reached disk")
			assert_eq(saved.static_ip, "172.19.0.50", "static_ip reached disk")
			assert_eq(saved.static_gateway, "172.19.0.1", "static_gateway reached disk")
		end
	},
	{
		name = "inform packet: handle_response setparam applies dhcp from system_cfg",
		fn = function()
			local st = sample_state({ip_mode = "static", static_ip = "172.19.0.50"})
			local cfg = {net = {lan_cpueth = "eth0"}}
			local resp = '{"_type":"setparam","system_cfg":"netconf.1.ip=172.19.0.2\\n'
				.. 'dhcpc.1.status=enabled\\ndhcpc.1.devname=br0\\n"}'
			local orig_pop = inform._populate_net_info
			inform._populate_net_info = function() end
			local calls = with_addressing(function() inform.handle_response(resp, st, cfg) end)
			inform._populate_net_info = orig_pop
			assert_eq(st.ip_mode, "dhcp", "ip_mode recorded as dhcp")
			assert_eq(st.static_ip, nil, "static_ip cleared on dhcp")
			assert_eq(#calls, 1, "one addressing apply")
			assert_true(calls[1].spec.dhcp, "back to DHCP")
			assert_eq(calls[1].iface, "lan", "on the management interface")
		end
	},
	{
		name = "inform packet: a static push that could not be applied is not recorded",
		fn = function()
			-- Recorded first, a refused commit still drove the startup
			-- reapply and the DHCP revert (upstream f6632f7).
			local cfg = {net = {lan_cpueth = "eth0"}}
			local resp = '{"_type":"setparam","system_cfg":"netconf.1.ip=172.19.0.50\\n'
				.. 'netconf.1.netmask=255.255.255.0\\nroute.1.gateway=172.19.0.1\\n"}'
			for _, outcome in ipairs({"failed", "rejected"}) do
				local st = sample_state({ip = "172.19.0.2"})
				local log = with_stderr(function()
					with_addressing(function() inform.handle_response(resp, st, cfg) end, outcome)
				end)
				assert_nil(st.ip_mode, outcome .. ": no ip_mode")
				assert_nil(st.static_ip, outcome .. ": no static_ip")
				assert_eq(st.ip, "172.19.0.2", outcome .. ": the address in use stays reported")
				assert_true(log:find("not applied on lan", 1, true) ~= nil, outcome .. ": logged")
			end
			-- A static push the interface already has is recorded.
			local st = sample_state()
			with_addressing(function() inform.handle_response(resp, st, cfg) end, "unchanged")
			assert_eq(st.ip_mode, "static", "unchanged: recorded")
			assert_eq(st.static_ip, "172.19.0.50", "unchanged: with its address")
		end
	},
	{
		name = "inform packet: a DHCP revert that could not be applied keeps the static record",
		fn = function()
			local cfg = {net = {lan_cpueth = "eth0"}}
			local resp = '{"_type":"setparam","system_cfg":"netconf.1.ip=172.19.0.2\\n'
				.. 'dhcpc.1.status=enabled\\ndhcpc.1.devname=br0\\n"}'
			local orig_pop = inform._populate_net_info
			local reread = 0
			inform._populate_net_info = function() reread = reread + 1 end
			local ok, err = pcall(function()
				for _, outcome in ipairs({"failed", "rejected"}) do
					local st = sample_state({ip_mode = "static", static_ip = "172.19.0.50"})
					local calls
					local log = with_stderr(function()
						calls = with_addressing(function() inform.handle_response(resp, st, cfg) end, outcome)
					end)
					assert_eq(#calls, 1, outcome .. ": the revert was tried")
					assert_eq(st.ip_mode, "static", outcome .. ": still static, as UCI is")
					assert_eq(st.static_ip, "172.19.0.50", outcome .. ": and the address with it")
					assert_true(log:find("staying static", 1, true) ~= nil, outcome .. ": logged")
				end
				assert_eq(reread, 0, "no lease to re-read")
			end)
			inform._populate_net_info = orig_pop
			if not ok then error(err, 0) end
		end
	},
	{
		-- The address lives in UCI, so a reboot keeps it; the startup check
		-- converges a state.json that says static with a UCI that does not
		-- (an upgrade from the `ip addr` days).
		name = "inform packet: _reapply_static_ip converges a persisted static address into UCI",
		fn = function()
			local st = sample_state({
				ip_mode        = "static",
				static_ip      = "172.19.0.50",
				static_netmask = "255.255.255.0",
				static_gateway = "172.19.0.1",
				static_dns     = {"1.1.1.1", "9.9.9.9"},
			})
			local orig_save = inform._state.save
			inform._state.save = function() end
			local ok
			local calls = with_addressing(function()
				ok = inform._reapply_static_ip(st, {net = {lan_cpueth = "eth0"}})
			end)
			inform._state.save = orig_save
			assert_true(ok, "reapply reports a change")
			assert_eq(calls[1].iface, "lan", "the management interface")
			assert_eq(calls[1].spec.static.ip, "172.19.0.50", "address")
			assert_eq(calls[1].spec.static.gateway, "172.19.0.1", "gateway")
			assert_eq(calls[1].spec.static.dns[2], "9.9.9.9", "DNS servers")
			local unchanged
			with_addressing(function()
				unchanged = inform._reapply_static_ip(st, {net = {lan_cpueth = "eth0"}})
			end, "unchanged")
			assert_false(unchanged, "UCI already right: nothing")
		end
	},
	{
		-- The board's own boot config already handles DHCP.
		name = "inform packet: _reapply_static_ip does nothing on dhcp or when never pushed",
		fn = function()
			local cfg = {net = {lan_cpueth = "eth0"}}
			local calls = with_addressing(function()
				assert_false(inform._reapply_static_ip(sample_state({ip_mode = "dhcp"}), cfg),
					"dhcp mode does not reapply")
				assert_false(inform._reapply_static_ip(sample_state(), cfg),
					"never-pushed IP Settings does not reapply")
				assert_false(inform._reapply_static_ip(
					sample_state({ip_mode = "static"}), cfg),
					"static mode with no recorded address does not reapply")
			end)
			assert_eq(#calls, 0, "no interface was touched in any of the three cases")
		end
	},
	{
		name = "inform packet: handle_response reads dhcpc.1.status=disabled as static, not DHCP",
		fn = function()
			-- The key's mere presence used to set dhcp=true regardless of its
			-- value: a dhcpc.1.status=disabled alongside netconf.1.ip would
			-- have misread a static push as DHCP and flushed the working
			-- static address. Defensive -- every capture so far carries
			-- =enabled, and a static push may simply omit the key (the test
			-- above) -- but the fix is correct under either wire shape.
			local st = sample_state()
			local cfg = {net = {lan_cpueth = "eth0"}}
			local resp = '{"_type":"setparam","system_cfg":"netconf.1.ip=172.19.0.50\\n'
				.. 'netconf.1.netmask=255.255.255.0\\nroute.1.gateway=172.19.0.1\\n'
				.. 'dhcpc.1.status=disabled\\ndhcpc.1.devname=br0\\n"}'
			with_addressing(function() inform.handle_response(resp, st, cfg) end)
			assert_eq(st.ip_mode, "static", "explicitly disabled dhcpc -> static path")
			assert_eq(st.static_ip, "172.19.0.50", "static address applied")
		end
	},
	{
		name = "inform packet: handle_response setparam does NOT flush dhcp on first contact",
		fn = function()
			-- A fresh device's very first system_cfg (and every steady-state
			-- reaffirmation) also carries dhcpc.1.status=enabled, but there's
			-- no prior static config to revert -- calling apply_dhcp here
			-- would needlessly (and, without a real DHCP server to grant a
			-- new lease, destructively) flush a working address. Confirmed
			-- live: this exact scenario stranded the validation container.
			local st = sample_state()  -- ip_mode starts nil, never "static"
			local cfg = {net = {lan_cpueth = "eth0"}}
			local resp = '{"_type":"setparam","system_cfg":"netconf.1.ip=172.19.0.2\\n'
				.. 'dhcpc.1.status=enabled\\ndhcpc.1.devname=br0\\n"}'
			local calls = with_addressing(function() inform.handle_response(resp, st, cfg) end)
			assert_eq(st.ip_mode, "dhcp", "ip_mode still recorded as dhcp")
			assert_eq(#calls, 0, "no DHCP apply -- nothing to revert")
		end
	},
	{
		name = "inform packet: _parse_wifi_system_cfg reads Roaming Assistant (btm_disassoc) per vap",
		fn = function()
			-- Wire format from the decompiled 10.6.101 generator, confirmed in a
			-- live diff: status is the builder's enabled/disabled boolean,
			-- threshold a plain dBm string, only on 5/6 GHz vaps; absent means off.
			local sys_cfg = "aaa.1.ssid=net\naaa.1.wpa=2\naaa.1.wpa.key.1.mgmt=WPA-PSK\n"
				.. "wireless.1.ssid=net\nwireless.1.parent=radio0\n"
				.. "aaa.2.ssid=net\naaa.2.wpa=2\naaa.2.wpa.key.1.mgmt=WPA-PSK\n"
				.. "wireless.2.ssid=net\nwireless.2.parent=radio1\n"
				.. "wireless.2.btm_disassoc.status=enabled\nwireless.2.btm_disassoc.threshold=-72\n"
			local _, vap_table = inform._parse_wifi_system_cfg(sys_cfg)
			assert_false(vap_table[1].roam_assist_enabled, "absent -> off")
			assert_nil(vap_table[1].roam_assist_rssi, "no threshold where off")
			assert_true(vap_table[2].roam_assist_enabled, "enabled")
			assert_eq(vap_table[2].roam_assist_rssi, -72, "threshold in dBm")
		end
	},
	{
		name = "inform packet: handle_response runs usteer and forces 802.11k/v for Roaming Assistant",
		fn = function()
			local st = sample_state()
			local args
			local orig = inform._usteer.set_enabled
			inform._usteer.set_enabled = function(...) args = {...} end
			local applied_opts
			inform._ucihelper = {
				apply_config = function(_, _, opts) applied_opts = opts end,
			}
			local sys_cfg = "aaa.1.ssid=openuf-test\naaa.1.wpa=2\n"
				.. "wireless.1.ssid=openuf-test\nwireless.1.parent=radio1\n"
				.. "wireless.1.btm_disassoc.status=enabled\nwireless.1.btm_disassoc.threshold=-75\n"
			local resp = ('{"_type":"setparam","system_cfg":"%s"}'):format(sys_cfg:gsub("\n", "\\n"))
			inform.handle_response(resp, st, {net = {lan_cpueth = "eth0"}})
			inform._usteer.set_enabled = orig
			inform._ucihelper = nil
			assert_false(args[1], "band steering itself stays off")
			assert_true(args[3], "usteer told Roaming Assistant is on")
			assert_true(applied_opts.roam_assist_active, "roam_assist_active threaded to apply_config")
			assert_false(applied_opts.band_steering_active, "band_steering_active untouched")
		end
	},
	{
		name = "inform packet: a push with Roaming Assistant off tells usteer so",
		fn = function()
			local st = sample_state()
			local args
			local orig = inform._usteer.set_enabled
			inform._usteer.set_enabled = function(...) args = {...} end
			local applied_opts
			inform._ucihelper = {
				apply_config = function(_, _, opts) applied_opts = opts end,
			}
			local sys_cfg = "aaa.1.ssid=openuf-test\naaa.1.wpa=2\n"
				.. "wireless.1.ssid=openuf-test\nwireless.1.parent=radio1\n"
			local resp = ('{"_type":"setparam","system_cfg":"%s"}'):format(sys_cfg:gsub("\n", "\\n"))
			inform.handle_response(resp, st, {net = {lan_cpueth = "eth0"}})
			inform._usteer.set_enabled = orig
			inform._ucihelper = nil
			assert_false(args[3], "usteer told Roaming Assistant is off")
			assert_false(applied_opts.roam_assist_active, "and apply_config")
		end
	},
	{
		name = "inform packet: _parse_wifi_system_cfg reads per-radio and per-VAP disable",
		fn = function()
			-- CONFIRMED live 2026-07-19: Radios -> Transmit Power -> Disabled
			-- moves radio.<n>.status enabled->disabled together with
			-- txpower_mode and every wireless.<n>.status on that radio.
			local sys_cfg = "radio.1.phyname=radio0\nradio.1.status=disabled\n"
				.. "radio.1.txpower_mode=disabled\n"
				.. "radio.2.phyname=radio1\nradio.2.status=enabled\n"
				.. "aaa.1.ssid=net\naaa.1.wpa=2\naaa.1.wpa.key.1.mgmt=WPA-PSK\n"
				.. "wireless.1.ssid=net\nwireless.1.parent=radio0\nwireless.1.status=disabled\n"
				.. "aaa.2.ssid=net\naaa.2.wpa=2\naaa.2.wpa.key.1.mgmt=WPA-PSK\n"
				.. "wireless.2.ssid=net\nwireless.2.parent=radio1\nwireless.2.status=enabled\n"
			local radio_table, vap_table = inform._parse_wifi_system_cfg(sys_cfg)
			assert_true(radio_table[1].disabled, "2.4 GHz radio disabled")
			assert_false(radio_table[2].disabled, "5 GHz radio explicitly enabled")
			assert_true(vap_table[1].disabled, "the disabled radio's VAP goes down with it")
			assert_false(vap_table[2].disabled, "the other radio's VAP stays up")
		end
	},
	{
		name = "inform packet: the site's regdomain reaches the radio as an alpha-2 country",
		fn = function()
			-- Exact shape from a real controller (UniFi Network 10.4.57, site
			-- set to Czechia): the code is ISO 3166-1 NUMERIC and is sent both
			-- unindexed and per radio, while UCI's `country` wants alpha-2.
			local radio_table = inform._parse_wifi_system_cfg(
				"radio.status=enabled\nradio.countrycode=203\n"
				.. "radio.1.phyname=radio0\nradio.1.countrycode=203\n"
				.. "radio.2.phyname=radio1\nradio.2.countrycode=203\n")
			assert_eq(radio_table[1].country, "CZ", "203 -> CZ on radio0")
			assert_eq(radio_table[2].country, "CZ", "203 -> CZ on radio1")
		end
	},
	{
		name = "inform packet: the unindexed countrycode is used when radios carry none",
		fn = function()
			local radio_table = inform._parse_wifi_system_cfg(
				"radio.countrycode=840\nradio.1.phyname=radio0\n")
			assert_eq(radio_table[1].country, "US", "global regdomain applied")
		end
	},
	{
		name = "inform packet: an unmapped country code leaves the regdomain alone",
		fn = function()
			-- Better an unchanged regdomain than a guessed one: writing the
			-- wrong domain changes which channels and power levels the radio
			-- will legally use.
			local radio_table = inform._parse_wifi_system_cfg(
				"radio.1.phyname=radio0\nradio.1.countrycode=999\n")
			assert_nil(radio_table[1].country, "unknown numeric -> no country written")
			local none = inform._parse_wifi_system_cfg("radio.1.phyname=radio0\n")
			assert_nil(none[1].country, "no countrycode at all -> nil")
		end
	},
	{
		name = "inform packet: radio/VAP disable is nil when the wire omits status",
		fn = function()
			-- Tri-state on purpose: a blob that never carries the key must not
			-- re-enable a radio or SSID the user disabled by hand in
			-- /etc/config/wireless. Only an explicit value writes.
			local radio_table, vap_table = inform._parse_wifi_system_cfg(
				"radio.1.phyname=radio0\n"
				.. "aaa.1.ssid=net\nwireless.1.ssid=net\nwireless.1.parent=radio0\n")
			assert_nil(radio_table[1].disabled, "absent radio status leaves UCI alone")
			assert_nil(vap_table[1].disabled, "absent vap status leaves UCI alone")
		end
	},
	{
		name = "inform packet: the radio-less blob's unindexed radio.status disables nothing",
		fn = function()
			-- The "# no wlan provisioned as no radio found" blob carries a bare
			-- radio.status=disabled with no phyname anywhere. Reading that as a
			-- per-radio signal would take every radio on the device down.
			--
			-- This is a regression pin, not a live guard: the tokenizer's
			-- ^(radio)%.(%d+)%.(.+)= shape cannot match a two-component key at
			-- all, so the protection is structural. Kept so that loosening the
			-- pattern later fails here rather than in the field.
			local radio_table = inform._parse_wifi_system_cfg(
				"# no wlan provisioned as no radio found\nradio.status=disabled\n"
				.. "radio.1.phyname=radio0\nradio.1.channel=6\n")
			assert_eq(#radio_table, 1, "the real radio is still parsed")
			assert_nil(radio_table[1].disabled, "unindexed radio.status is not a per-radio signal")
		end
	},
	{
		name = "inform packet: _parse_switch_system_cfg treats the gated-off baseline as disabled",
		fn = function()
			-- B0, verbatim from the live capture 2026-07-19. The port entries
			-- are ALWAYS present -- one per the controller's model-registry
			-- port count -- so the block's presence must never be read as
			-- "enabled". Same trap as bcfilt/macacl/qos.vap.
			local sw = inform._parse_switch_system_cfg(
				"switch.dot1x.status=disabled\nswitch.jumboframes=disabled\n"
				.. "switch.port.1.name=PoE Out + Data\nswitch.port.1.opmode=switch\n"
				.. "switch.port.2.name=Data\nswitch.port.2.opmode=switch\n"
				.. "switch.status=disabled\nswitch.vlan.status=disabled\n")
			assert_not_nil(sw, "block was present")
			assert_false(sw.enabled, "gated off -- presence is not the discriminator")
			assert_nil(next(sw.ports), "inventory-only ports carry no override")
		end
	},
	{
		name = "inform packet: _parse_switch_system_cfg returns nil when no switch block is sent",
		fn = function()
			assert_nil(inform._parse_switch_system_cfg("radio.1.phyname=radio0\n"),
				"absent block is distinct from a gated-off one")
		end
	},
	{
		name = "inform packet: _parse_switch_system_cfg extracts the per-port VLAN override",
		fn = function()
			-- C2/C3, verbatim from the live capture: port 2 native VLAN 20,
			-- VLAN 1 excluded from it. Slot numbers (vlan.1/vlan.2) are NOT
			-- VLAN ids -- vlan.2 is VLAN 20 -- so the resolution through .id
			-- is load-bearing.
			local sw = inform._parse_switch_system_cfg(
				"switch.status=enabled\nswitch.vlan.status=enabled\n"
				.. "switch.port.1.name=PoE Out + Data\nswitch.port.1.opmode=switch\n"
				.. "switch.port.2.name=Data\nswitch.port.2.opmode=switch\n"
				.. "switch.port.2.pvid=20\n"
				.. "switch.vlan.1.id=1\nswitch.vlan.1.mode=untagged\nswitch.vlan.1.status=enabled\n"
				.. "switch.vlan.1.port.2.mode=exclude\n"
				.. "switch.vlan.2.id=20\nswitch.vlan.2.mode=tagged\nswitch.vlan.2.status=enabled\n"
				.. "switch.vlan.2.port.2.mode=untagged\n")
			assert_true(sw.enabled, "both gates enabled")
			assert_eq(sw.ports[2].pvid, 20, "native VLAN read off the port")
			assert_eq(sw.ports[2].vlans[20], "untagged", "membership keyed by VLAN id, not slot")
			assert_eq(sw.ports[2].vlans[1], "exclude", "Block All maps to exclude")
			assert_nil(sw.ports[1], "untouched port carries no override")
			assert_true(sw.vlans[20].enabled, "VLAN 20 resolved from slot 2")
			assert_eq(sw.vlans[1].mode, "untagged", "VLAN 1 device-wide default")
		end
	},
	{
		name = "inform packet: _parse_switch_system_cfg reads teardown as the absence of port keys",
		fn = function()
			-- C4: reverting a port drops its three keys entirely and the blob
			-- returns byte-identical to the gate-on baseline. Teardown is
			-- therefore expressible -- absence means default.
			local sw = inform._parse_switch_system_cfg(
				"switch.status=enabled\nswitch.vlan.status=enabled\n"
				.. "switch.port.2.name=Data\nswitch.port.2.opmode=switch\n"
				.. "switch.vlan.1.id=1\nswitch.vlan.1.mode=untagged\nswitch.vlan.1.status=enabled\n"
				.. "switch.vlan.2.id=20\nswitch.vlan.2.mode=tagged\nswitch.vlan.2.status=enabled\n")
			assert_true(sw.enabled, "feature still on")
			assert_nil(next(sw.ports), "no port overrides remain")
		end
	},
	{
		name = "inform packet: minrssi survives the triple rename (wire -> UCI -> readback -> dBm)",
		fn = function()
			-- The value crosses three renames no per-side test covers as one
			-- chain: parse emits radio_table[].min_rssi (raw wire units),
			-- apply_config writes UCI minrssi_rssi, get_radio_table reads it
			-- back as min_rssi_raw, and build_json converts it to the
			-- outbound min_rssi dBm. A rename on any hop keeps every per-side
			-- test green while the feature dies silently -- this drives one
			-- value through all four.
			local ucihelper, db = new_apply_env()
			-- The wifi-device section exists on any real device (board
			-- config); rf_config only sets options and the mock's foreach
			-- filters on .type, so pre-create it here.
			ucihelper._uci.cursor():set("wireless", "radio0", "wifi-device")
			local rt, vt = inform._parse_wifi_system_cfg(
				"radio.1.phyname=radio0\nradio.1.channel=6\n"
				.. "stamgr.1.status=true\nstamgr.1.radio=ng\n"
				.. "stamgr.1.minrssi.status=true\nstamgr.1.minrssi.rssi=15\n")
			ucihelper.apply_config({radio_table = rt, vap_table = vt}, nil)
			assert_eq(db.wireless.radio0.minrssi_rssi, "15", "wire raw value landed in UCI")

			ucihelper._popen = function(cmd)
				if cmd:find("network.wireless", 1, true) then
					return '{"radio0":{"interfaces":[{"ifname":"wlan0"}]}}'
				end
				return ""
			end
			local orig_uci   = inform._ucihelper
			local orig_stats = inform._sysinfo.radio_stats
			local orig_run   = inform._sysinfo._run_cmd
			local orig_read  = inform._sysinfo._read_file
			inform._ucihelper = ucihelper
			inform._sysinfo._run_cmd = function() return "" end
			inform._sysinfo._read_file = function() return "" end
			local ok, err = pcall(function()
				-- Driven twice with wildly different noise floors, because the
				-- conversion must NOT depend on one. The wire encoding is a
				-- fixed raw = dbm + 95 (the controller never learns a radio's
				-- noise floor, so it has nothing else to encode with), and
				-- adding live noise instead made the same setting mean -75 on
				-- an mt76 radio and -92 on an ath9k one -- it only looked
				-- right on the ath10k radio it was written against, whose
				-- floor happens to be exactly -95.
				for _, noise in ipairs({-90, -107, -95}) do
					inform._sysinfo.radio_stats = function()
						return {{freq = 2437, noise = noise, in_use = true,
							channel_time = 100, channel_time_busy = 10}}
					end
					local d = require("cjson").decode(inform.build_json(sample_state(), nil, nil))
					assert_true(d.radio_table[1].min_rssi_enabled,
						"enabled flag survived the chain")
					assert_eq(d.radio_table[1].min_rssi, -80,
						"15 raw -> -80 dBm, whatever the noise floor reads (" .. noise .. ")")
				end
			end)
			inform._ucihelper = orig_uci
			inform._sysinfo.radio_stats = orig_stats
			inform._sysinfo._run_cmd = orig_run
			inform._sysinfo._read_file = orig_read
			if not ok then error(err, 0) end
		end
	},
	{
		name = "inform packet: use_aes_gcm is tri-state -- absent leaves st.use_gcm alone, false clears",
		fn = function()
			-- Every wifi field got tri-state coverage; this mgmt_cfg one
			-- never did. Absent must not clobber a previously negotiated GCM
			-- mode; an explicit false must clear it.
			local st = sample_state({use_gcm = true, adopted = true})
			inform.handle_response(
				'{"_type":"setparam","mgmt_cfg":"cfgversion=9\\n"}', st)
			assert_true(st.use_gcm, "absent key leaves the negotiated mode alone")
			inform.handle_response(
				'{"_type":"setparam","mgmt_cfg":"use_aes_gcm=false\\n"}', st)
			assert_false(st.use_gcm, "explicit false clears it")
		end
	},
	{
		name = "inform packet: handle_response restores the stock ports on an explicit Port VLAN disable",
		fn = function()
			-- Unticking the device-level "Port VLAN" box keeps the switch.*
			-- block on the wire with both gates at =disabled (the live-captured
			-- baseline shape). That must route to switchvlan.restore(st) --
			-- apply() alone just early-returns and openUF's port layout
			-- survives forever.
			local st = sample_state()
			local calls = {}
			local orig = inform._switchvlan
			inform._switchvlan = {
				apply   = function() calls[#calls + 1] = "apply" end,
				restore = function(got_st) calls[#calls + 1] = "restore"
					assert_eq(got_st, st, "restore gets the state ledger") end,
			}
			local sys_cfg = "switch.status=disabled\nswitch.vlan.status=disabled\n"
				.. "switch.port.1.name=Data\nswitch.port.1.opmode=switch\n"
			local resp = ('{"_type":"setparam","system_cfg":"%s"}'):format(sys_cfg:gsub("\n", "\\n"))
			inform.handle_response(resp, st, nil)
			inform._switchvlan = orig
			assert_eq(table.concat(calls, ","), "restore", "restore called, apply not")
		end
	},
	{
		name = "inform packet: handle_response leaves the switch alone when no switch block is sent",
		fn = function()
			-- Absent block (older controller, partial push) is tri-state
			-- "no opinion": apply(nil, ...) -- itself a no-op -- and never
			-- restore, which would tear down state the push said nothing about.
			local st = sample_state()
			local calls = {}
			local orig = inform._switchvlan
			inform._switchvlan = {
				apply   = function(sw) calls[#calls + 1] = "apply"
					assert_nil(sw, "no switch keys -> parsed nil") end,
				restore = function() calls[#calls + 1] = "restore" end,
			}
			local resp = '{"_type":"setparam","system_cfg":"aaa.1.ssid=x\\nwireless.1.ssid=x\\nwireless.1.parent=radio0\\n"}'
			inform.handle_response(resp, st, nil)
			inform._switchvlan = orig
			assert_eq(table.concat(calls, ","), "apply", "apply called with nil, restore never")
		end
	},
	{
		name = "inform packet: _report_dropped_keys summarizes unrecognized keys by prefix",
		fn = function()
			-- The feedback loop that macacl.*/qos.vap.* needed: no tokenizer
			-- here has an else branch, so a whole feature can sit in every
			-- capture unnoticed. Indices collapse to <n> so a multi-VAP blob
			-- reports one line per key SHAPE, not one per instance.
			local out = with_stderr(function()
				inform._debug_dropped_keys = true
				inform._report_dropped_keys("system_cfg",
					"aaa.1.ssid=known\nswitch.port.1.name=Port 1\nswitch.port.2.name=Port 2\n"
					.. "switch.status=enabled\n",
					{"^aaa%.%d+%."})
			end)
			assert_contains(out, "3 dropped key(s)", "counts every dropped key")
			assert_contains(out, "switch.port.<n>.name x2", "indices collapsed, instances counted")
			assert_contains(out, "switch.status x1", "non-indexed key reported as-is")
			assert_nil(out:find("aaa", 1, true), "recognized keys are not reported")
		end
	},
	{
		name = "inform packet: _report_dropped_keys never emits values",
		fn = function()
			-- These blobs carry aaa.<n>.wpa.psk and mgmt_cfg's authkey, and
			-- this goes to the log. Prefixes and counts only.
			local out = with_stderr(function()
				inform._debug_dropped_keys = true
				inform._report_dropped_keys("mgmt_cfg",
					"authkey=ccc32a3bbe40157773294de8ed683627\nsecret.thing=hunter2\n",
					{})
			end)
			assert_contains(out, "authkey x1", "key name reported")
			assert_nil(out:find("ccc32a3b", 1, true), "authkey value never logged")
			assert_nil(out:find("hunter2", 1, true), "no value of any key is logged")
		end
	},
	{
		name = "inform packet: _report_dropped_keys is silent when off, clean, or comment-only",
		fn = function()
			local out = with_stderr(function()
				inform._debug_dropped_keys = false
				inform._report_dropped_keys("system_cfg", "switch.status=enabled\n", {})
			end)
			assert_eq(out, "", "silent when the debug gate is off")

			out = with_stderr(function()
				inform._debug_dropped_keys = true
				inform._report_dropped_keys("system_cfg", "aaa.1.ssid=x\n", {"^aaa%.%d+%."})
			end)
			assert_eq(out, "", "silent when every key is recognized")

			out = with_stderr(function()
				inform._debug_dropped_keys = true
				-- A radio-less blob carries this literal comment.
				inform._report_dropped_keys("system_cfg",
					"# no wlan provisioned as no radio found\n\n", {})
			end)
			assert_eq(out, "", "comments and blank lines are not keys")

			inform._debug_dropped_keys = false  -- don't leak the gate into later tests
		end
	},
	{
		name = "inform packet: handle_response reports dropped keys only with the debug gate on",
		fn = function()
			-- End-to-end through the real RECOGNIZED_* lists. qos.if.* is a
			-- genuine never-consumed block (the interface inventory that
			-- accompanies qos.vap.*), so it is the honest probe.
			local sys_cfg = "netconf.1.ip=172.19.0.50\\nqos.if.1.devname=eth0\\n"
			local resp = ('{"_type":"setparam","system_cfg":"%s"}'):format(sys_cfg)

			-- The blob's netconf key reaches the real static-IP apply path
			-- (cfg.net is present): stubbed, as it writes /etc/config/network.
			local orig_nm = inform._netmodel
			inform._netmodel = setmetatable({apply_addressing = function() return false, "unchanged" end},
				{__index = orig_nm})

			local out = with_stderr(function()
				inform.handle_response(resp, sample_state(), {net = {lan_cpueth = "eth0"}})
			end)
			assert_eq(out, "", "silent without cfg.config.debug_dump_file")

			out = with_stderr(function()
				inform.handle_response(resp, sample_state(), {
					net = {lan_cpueth = "eth0"},
					config = {debug_dump_file = "/dev/null"},
				})
			end)
			inform._netmodel = orig_nm
			assert_contains(out, "system_cfg:", "reports against the real recognized list")
			assert_contains(out, "qos.if.<n>.devname", "surfaces a block openUF drops")
			assert_nil(out:find("netconf", 1, true), "a consumed key is not reported")

			inform._debug_dropped_keys = false
		end
	},
	{
		name = "inform packet: _parse_wifi_system_cfg skips a WPA-Enterprise WLAN with no RADIUS server",
		fn = function()
			-- An Enterprise WLAN carries mgmt=WPA-EAP and NO wpa.psk. Without a
			-- RADIUS server (no profile, or every server lacking an IP or
			-- secret, which the controller drops) it used to fall through to
			-- security="wpa2", a psk2 section with a nil key hostapd refuses
			-- silently. The only honest outcome is to drop it and say so.
			local sys_cfg = "aaa.1.ssid=corp\naaa.1.wpa=2\naaa.1.wpa.key.1.mgmt=WPA-EAP\n"
				.. "wireless.1.ssid=corp\nwireless.1.parent=radio0\n"
				.. "aaa.2.ssid=guest\naaa.2.wpa=2\naaa.2.wpa.key.1.mgmt=WPA-PSK\n"
				.. "aaa.2.wpa.psk=secret123\n"
				.. "wireless.2.ssid=guest\nwireless.2.parent=radio0\n"
			local said = ""
			local real = io.stderr
			io.stderr = {write = function(_, m) said = said .. m end}
			local _, vap_table = inform._parse_wifi_system_cfg(sys_cfg)
			io.stderr = real
			assert_eq(#vap_table, 1, "only the PSK WLAN survives")
			assert_eq(vap_table[1].ssid, "guest", "the Enterprise WLAN was dropped, not mis-provisioned")
			assert_eq(vap_table[1].security, "wpa2", "the PSK WLAN is unaffected")
			assert_contains(said, "no usable RADIUS server", "and the reason is logged")
		end
	},
	{
		name = "inform packet: a WPA-Enterprise system_cfg reaches UCI with its RADIUS servers",
		fn = function()
			-- Synthetic block in the key names and order of the 10.6.106
			-- generator (VAZShipWTNxlo, isEAP branch; PROTOCOL-VALIDATION.md
			-- "WPA-Enterprise and RADIUS"). Not a capture.
			local sys_cfg = table.concat({
				"aaa.1.pmf.status=enabled", "aaa.1.pmf.mode=1", "aaa.1.ft.status=enabled",
				"aaa.1.br.devname=br0", "aaa.1.devname=ath0", "aaa.1.driver=madwifi",
				"aaa.1.ssid=corp", "aaa.1.status=enabled", "aaa.1.wpa=2",
				"aaa.1.eapol_version=2", "aaa.1.wpa.group_rekey=3600", "aaa.1.id=0123456789abcdef01234567",
				"aaa.1.wpa.key.1.mgmt=WPA-EAP", "aaa.1.auth_cache=enabled",
				"aaa.1.radius.auth.1.ip=192.0.2.10", "aaa.1.radius.auth.1.port=1812",
				"aaa.1.radius.auth.1.secret=s3cr3t-1",
				"aaa.1.radius.auth.2.ip=192.0.2.11", "aaa.1.radius.auth.2.port=1812",
				"aaa.1.radius.auth.2.secret=s3cr3t-1",
				-- A third server behind another secret: OpenWrt cannot
				-- express it alongside the first.
				"aaa.1.radius.auth.3.ip=192.0.2.12", "aaa.1.radius.auth.3.port=1645",
				"aaa.1.radius.auth.3.secret=other",
				"aaa.1.radius.acct.1.ip=192.0.2.10", "aaa.1.radius.acct.1.port=1813",
				"aaa.1.radius.acct.1.secret=s3cr3t-1",
				"aaa.1.interim_update.status=enabled", "aaa.1.interim_update.interval=600",
				"aaa.1.dynamic_vlan=1", "aaa.1.hs20.status=disabled",
				"aaa.1.wpa.1.pairwise=CCMP", "aaa.1.pmf.cipher=AES-128-CMAC",
				"aaa.1.nas_identifier=ap-corp", "aaa.1.radius.macacl.status=disabled",
				"aaa.1.hide_ssid=false",
				"wireless.1.devname=ath0", "wireless.1.ssid=corp", "wireless.1.parent=radio0",
				-- A tagged PSK WLAN: the VLAN this AP carries anyway.
				"aaa.2.ssid=iot", "aaa.2.wpa=2", "aaa.2.wpa.key.1.mgmt=WPA-PSK",
				"aaa.2.wpa.psk=basepass123", "aaa.2.br.devname=br0.20", "aaa.2.devname=ath1",
				"wireless.2.devname=ath1", "wireless.2.ssid=iot", "wireless.2.parent=radio0",
			}, "\n") .. "\n"
			local said = ""
			local real = io.stderr
			io.stderr = {write = function(_, m) said = said .. m end}
			local ok, err = pcall(function()
				local rt, vt = inform._parse_wifi_system_cfg(sys_cfg)
				assert_eq(#vt, 2, "both WLANs")
				assert_eq(vt[1].security, "wpa2-eap", "WPA2-Enterprise")
				assert_nil(vt[1].x_passphrase, "no PSK on an Enterprise WLAN")
				assert_eq(#vt[1].radius.auth, 3, "every well-formed server parsed")
				local ucihelper, db = new_apply_env()
				ucihelper._bcfilter = {reconcile = function() end}
				ucihelper._shaper   = {reconcile = function() end}
				ucihelper.apply_config({radio_table = rt, vap_table = vt},
					{net = {lan_cpueth = "eth1"}})
				local s = db.wireless.openuf_radio0_corp
				assert_eq(s.encryption, "wpa2+ccmp", "OpenWrt's WPA2-EAP")
				assert_eq(table.concat(s.auth_server, ","), "192.0.2.10,192.0.2.11",
					"the servers sharing the first one's port and secret")
				assert_eq(s.auth_port, "1812", "auth port")
				assert_eq(s.auth_secret, "s3cr3t-1", "auth secret")
				assert_eq(table.concat(s.acct_server, ","), "192.0.2.10", "accounting server")
				assert_eq(s.acct_port, "1813", "acct port")
				assert_eq(s.acct_secret, "s3cr3t-1", "acct secret")
				assert_eq(s.acct_interval, "600", "interim updates")
				assert_eq(s.nasid, "ap-corp", "NAS-Identifier")
				assert_eq(s.auth_cache, "1", "auth_cache (okc)")
				assert_eq(s.dynamic_ownip, "1", "NAS-IP-Address from the egress interface")
				assert_eq(s.dynamic_vlan, "1", "RADIUS VLAN optional")
				assert_eq(s.ieee80211r, "1", "FT on")
				assert_eq(s.key, "s3cr3t-1", "FT key holders derive from the RADIUS secret")
				local v = db.wireless.openuf_radio0_corp_vlan20
				assert_not_nil(v, "a wifi-vlan for the VLAN this AP carries")
				assert_eq(v.vid, "20", "vid")
				assert_eq(v.iface[1], "openuf_radio0_corp", "tied to the Enterprise VAP")
				assert_eq(v.network[1], "openuf_vlan20", "on that VLAN's network")
				assert_nil(db.wireless.openuf_radio0_iot_vlan20, "the PSK WLAN gets none")
				assert_nil(db.wireless.openuf_radio0_iot.auth_server, "nor any RADIUS")
				assert_contains(said, "authentication server 3 left out", "the dropped server is logged")
			end)
			io.stderr = real
			if not ok then error(err, 0) end
		end
	},
	{
		name = "inform packet: RADIUS DAS keys give the WLAN a 127.0.0.1-only listener and the dispatcher a plan",
		fn = function()
			-- 10.6.106 VAZShipWTNxlo with fw_caps 0x100000, DAS and accounting
			-- on (synthetic, generator key names and order).
			local sys_cfg = table.concat({
				"aaa.radius.dad.status=enabled", "aaa.radius.dad.port=3799",
				"aaa.1.ssid=corp", "aaa.1.status=enabled", "aaa.1.wpa=2",
				"aaa.1.br.devname=br0", "aaa.1.devname=ath0",
				"aaa.1.wpa.key.1.mgmt=WPA-EAP", "aaa.1.wpa.1.pairwise=CCMP",
				"aaa.1.radius.auth.1.ip=192.0.2.10", "aaa.1.radius.auth.1.port=1812",
				"aaa.1.radius.auth.1.secret=s3cr3t-1",
				"aaa.1.radius.das.status=enabled", "aaa.1.radius.das.port=3801",
				"aaa.1.radius.dad.status=enabled",
				"aaa.1.radius.acct.1.ip=192.0.2.10", "aaa.1.radius.acct.1.port=1813",
				"aaa.1.radius.acct.1.secret=s3cr3t-1",
				"aaa.1.radius.das.client=192.0.2.10", "aaa.1.radius.das.secret=s3cr3t-1",
				"aaa.1.radius.dad.client.1.cidr=192.0.2.10/32",
				"aaa.1.radius.dad.client.1.secret=s3cr3t-1",
				"aaa.1.radius.acct.2.ip=192.0.2.11", "aaa.1.radius.acct.2.port=1813",
				"aaa.1.radius.acct.2.secret=s3cr3t-2",
				"aaa.1.radius.dad.client.2.cidr=192.0.2.11/32",
				"aaa.1.radius.dad.client.2.secret=s3cr3t-2",
				"aaa.1.nas_identifier=ap-corp",
				"wireless.1.devname=ath0", "wireless.1.ssid=corp", "wireless.1.parent=radio0",
			}, "\n") .. "\n"
			local das = require("openwrt.das")
			local file, orig = os.tmpname(), das.FILE
			das.FILE = file
			local ok, err = pcall(function()
				local rt, vt = inform._parse_wifi_system_cfg(sys_cfg)
				local d = vt[1].radius.das
				assert_not_nil(d, "das parsed")
				assert_eq(d.port, 3801, "the WLAN's internal port")
				assert_eq(#d.clients, 2, "every dispatcher client")
				assert_eq(d.clients[2].cidr, "192.0.2.11/32", "second accounting server")
				assert_eq(d.clients[2].secret, "s3cr3t-2", "with its own secret")
				assert_eq(d.listen, 3799, "aaa.radius.dad.port")
				local ucihelper, db = new_apply_env()
				ucihelper._bcfilter = {reconcile = function() end}
				ucihelper._shaper   = {reconcile = function() end}
				ucihelper.apply_config({radio_table = rt, vap_table = vt},
					{net = {lan_cpueth = "eth1"}})
				local s = db.wireless.openuf_radio0_corp
				assert_eq(s.dae_client, "127.0.0.1", "only the dispatcher may reach hostapd's listener")
				assert_eq(s.dae_port, "3801", "on the controller's port")
				assert_eq(s.dae_secret, "s3cr3t-1", "with the WLAN's DAS secret")
				local f = io.open(file, "r")
				local plan = das.load(f and f:read("*a"))
				if f then f:close() end
				assert_eq(#plan, 1, "one WLAN in the plan")
				assert_eq(plan[1].port, 3801, "plan port")
				assert_eq(plan[1].nas_id, "ap-corp", "plan NAS-Identifier")
				assert_eq(plan[1].ssid, "corp", "plan SSID")
				assert_eq(plan[1].clients[1].cidr .. "," .. plan[1].clients[2].cidr,
					"192.0.2.10/32,192.0.2.11/32", "plan clients")
				assert_eq(plan[1].clients[2].secret, "s3cr3t-2", "each with its own secret")
				assert_eq(plan[1].secret, "s3cr3t-1", "hostapd's secret")
				assert_eq(das.listen_port(plan), 3799, "the dispatcher's port")
			end)
			das.FILE = orig
			os.remove(file)
			if not ok then error(err, 0) end
		end
	},
	{
		name = "inform packet: Enterprise generations map onto OpenWrt's eap encryptions",
		fn = function()
			local function enc(extra)
				local sys_cfg = "aaa.1.ssid=corp\naaa.1.wpa=2\naaa.1.wpa.key.1.mgmt=WPA-EAP\n"
					.. "aaa.1.radius.auth.1.ip=192.0.2.10\naaa.1.radius.auth.1.port=1812\n"
					.. "aaa.1.radius.auth.1.secret=s3cr3t\naaa.1.dynamic_vlan=0\n"
					.. "aaa.1.wpa.1.pairwise=" .. (extra.cipher or "CCMP") .. "\n"
					.. (extra.keys or "")
					.. "wireless.1.ssid=corp\nwireless.1.parent=radio0\n"
				local rt, vt = inform._parse_wifi_system_cfg(sys_cfg)
				local ucihelper, db = new_apply_env()
				ucihelper._bcfilter = {reconcile = function() end}
				ucihelper._shaper   = {reconcile = function() end}
				ucihelper.apply_config({radio_table = rt, vap_table = vt}, nil)
				local s = db.wireless.openuf_radio0_corp
				return vt[1].security, s.encryption, s
			end
			local sec, e, s = enc({})
			assert_eq(sec .. " " .. e, "wpa2-eap wpa2+ccmp", "WPA2-Enterprise")
			assert_nil(s.key, "no key without FT")
			assert_nil(s.dynamic_vlan, "dynamic_vlan=0: left at OpenWrt's 0")
			assert_nil(s.acct_server, "no accounting servers, none written")
			sec, e = enc({keys = "aaa.1.wpa3.support=enabled\naaa.1.wpa3.transition=disabled\n"})
			assert_eq(sec .. " " .. e, "wpa3-eap wpa3+ccmp", "WPA3-Enterprise")
			sec, e = enc({keys = "aaa.1.wpa3.support=enabled\naaa.1.wpa3.transition=enabled\n"})
			assert_eq(sec .. " " .. e, "wpa2/wpa3-eap wpa3-mixed+ccmp", "WPA2/WPA3-Enterprise")
			sec, e = enc({cipher = "CCMP", keys = "aaa.1.wpa3.support=enabled\n"
				.. "aaa.1.wpa3.transition=disabled\naaa.1.wpa3.enhanced_192=enabled\n"})
			assert_eq(sec .. " " .. e, "wpa3-eap192 wpa3-192+gcmp256", "192-bit: always GCMP-256")
		end
	},
	{
		name = "inform packet: RADIUS MAC authentication is enforced in hostapd's format, or the WLAN skipped",
		fn = function()
			local function run(macacl, servers)
				local sys_cfg = "aaa.1.ssid=lab\naaa.1.wpa=2\naaa.1.wpa.key.1.mgmt=WPA-PSK\n"
					.. "aaa.1.wpa.psk=basepass123\naaa.1.wpa.1.pairwise=CCMP\n"
					.. (servers == false and "" or
						"aaa.1.radius.auth.1.ip=192.0.2.10\naaa.1.radius.auth.1.port=1812\n"
						.. "aaa.1.radius.auth.1.secret=s3cr3t\naaa.1.dynamic_vlan=0\n")
					.. macacl
					.. "wireless.1.ssid=lab\nwireless.1.parent=radio0\n"
				local said = ""
				local real = io.stderr
				io.stderr = {write = function(_, m) said = said .. m end}
				local ok, rt, vt = pcall(inform._parse_wifi_system_cfg, sys_cfg)
				io.stderr = real
				if not ok then error(rt, 0) end
				return vt, said, rt
			end
			local on = "aaa.1.radius.macacl.status=enabled\naaa.1.radius.macacl.emptypassword=disabled\n"
			local vt, _, rt = run(on .. "aaa.1.radius.macacl.format=%.2x%.2x%.2x%.2x%.2x%.2x\n")
			assert_eq(#vt, 1, "the default format is hostapd's")
			assert_true(vt[1].radius_mac_auth, "MAC authentication on")
			local ucihelper, db = new_apply_env()
			ucihelper._bcfilter = {reconcile = function() end}
			ucihelper._shaper   = {reconcile = function() end}
			ucihelper.apply_config({radio_table = rt, vap_table = vt}, nil)
			local s = db.wireless.openuf_radio0_lab
			assert_eq(s.encryption, "psk2+ccmp", "still a PSK WLAN")
			assert_eq(s.key, "basepass123", "with its key")
			assert_eq(s.auth_server[1], "192.0.2.10", "asking this server")
			local raw = table.concat(s.hostapd_bss_options or {}, ";")
			assert_contains(raw, "macaddr_acl=2", "macaddr_acl=2 written last, as a raw line")
			assert_nil(s.ppsk, "psk_radius absent: no ppsk")

			local said
			vt, said = run(on .. "aaa.1.radius.macacl.format=%.2X:%.2X:%.2X:%.2X:%.2X:%.2X\n")
			assert_eq(#vt, 0, "another format cannot be sent: skipped, not opened up")
			assert_contains(said, "format", "and why")
			vt = run("aaa.1.radius.macacl.status=enabled\naaa.1.radius.macacl.emptypassword=enabled\n"
				.. "aaa.1.radius.macacl.format=%.2x%.2x%.2x%.2x%.2x%.2x\n")
			assert_eq(#vt, 0, "an empty password cannot be sent either")
			vt = run(on, false)
			assert_eq(#vt, 0, "no server: skipped")
			vt = run("aaa.1.radius.macacl.status=disabled\n")
			assert_eq(#vt, 1, "off: an ordinary WLAN")
			assert_nil(vt[1].radius, "and no RADIUS written for it")
		end
	},
	{
		name = "inform packet: handle_response setparam applies DNS servers in wire order",
		fn = function()
			-- resolv.nameserver.<k>.ip is part of the same "IP Settings" push as
			-- netconf/route (PROTOCOL-VALIDATION.md). <k> is the controller's
			-- primary/secondary ordering and is load-bearing -- resolv.conf's
			-- line order is the resolver's preference order -- so the blob
			-- below deliberately lists index 2 before index 1.
			--
			-- Note this does NOT prove the parser's table.sort: for contiguous
			-- keys 1..n Lua's pairs() walks the array part in order anyway, so
			-- this passes with the sort removed (mutation-tested). The sort is
			-- there for SPARSE indices (1 and 5, say), where the hash part's
			-- iteration order is unspecified and genuinely needs it -- a case
			-- no deterministic test can pin down.
			local st = sample_state()
			local cfg = {net = {lan_cpueth = "eth0"}}
			local resp = '{"_type":"setparam","system_cfg":"netconf.1.ip=172.19.0.50\\n'
				.. 'netconf.1.netmask=255.255.255.0\\nroute.1.gateway=172.19.0.1\\n'
				.. 'resolv.nameserver.2.ip=8.8.8.8\\nresolv.nameserver.1.ip=192.168.1.1\\n"}'
			local calls = with_addressing(function() inform.handle_response(resp, st, cfg) end)
			assert_eq(table.concat(calls[1].spec.static.dns, " "), "192.168.1.1 8.8.8.8",
				"handed to UCI in wire-index order")
			assert_eq(st.static_dns[1], "192.168.1.1", "primary DNS persisted first")
			assert_eq(st.static_dns[2], "8.8.8.8", "secondary DNS persisted second")
		end
	},
	{
		name = "inform packet: handle_response leaves DNS alone on the dhcp path",
		fn = function()
			-- The lease supplies DNS. Rewriting resolv.conf on every
			-- steady-state "still DHCP" push would fight the DHCP client for
			-- ownership -- same hazard as the flush+re-lease guard above.
			local st = sample_state({ip_mode = "static", static_dns = {"1.1.1.1"}})
			local resp = '{"_type":"setparam","system_cfg":"netconf.1.ip=172.19.0.2\\n'
				.. 'dhcpc.1.status=enabled\\nresolv.nameserver.1.ip=192.168.1.1\\n"}'
			local orig_pop = inform._populate_net_info
			inform._populate_net_info = function() end
			local calls = with_addressing(function()
				inform.handle_response(resp, st, {net = {lan_cpueth = "eth0"}})
			end)
			inform._populate_net_info = orig_pop
			assert_eq(st.static_dns, nil, "stale static DNS cleared from state")
			assert_nil(calls[1].spec.static, "DHCP: no DNS handed over, the lease supplies it")
		end
	},
	{
		name = "inform packet: handle_response neither applies nor records a static IP without cfg.net",
		fn = function()
			-- Same nil-safety convention as cfg.led -- absent per-model
			-- interface config means nothing touches the host. Nor is it
			-- recorded: the record is what the device runs (upstream f6632f7),
			-- and the startup reapply and the DHCP revert act on it.
			local st = sample_state()
			local resp = '{"_type":"setparam","system_cfg":"netconf.1.ip=172.19.0.50\\n"}'
			local ok, cmds
			local log = with_stderr(function()
				cmds = with_addressing(function() ok = pcall(inform.handle_response, resp, st, nil) end)
			end)
			assert_true(log:find("not applied", 1, true) ~= nil, "and says so")
			assert_true(ok, "no error without cfg")
			assert_nil(st.ip_mode, "no static mode recorded")
			assert_nil(st.static_ip, "no static address recorded")
			assert_eq(#cmds, 0, "no interface command issued without cfg.net")
			assert_eq(st.ip, "192.168.1.100", "live st.ip untouched")
		end
	},
	{
		name = "inform packet: _parse_wifi_system_cfg extracts vap_table and radio_table from a real captured blob",
		fn = function()
			-- Real captured shape (PROTOCOL-VALIDATION.md, feature matrix:
			-- SSID push): WiFi config arrives as flat
			-- aaa.<n>.*/wireless.<n>.*/radio.<n>.*
			-- keys, not resp.vap_table/radio_table JSON.
			local sys_cfg = "radio.1.phyname=radio0\nradio.1.channel=auto\nradio.1.txpower=auto\n"
				.. "radio.2.phyname=radio1\nradio.2.channel=36\nradio.2.txpower=17\n"
				.. "aaa.1.ssid=openuf-test\naaa.1.wpa=2\naaa.1.wpa.psk=TestPass123\n"
				.. "aaa.1.wpa.key.1.mgmt=WPA-PSK\naaa.1.ft.status=disabled\n"
				.. "aaa.1.id=6a540dd2ffb26b8537ec967d\n"
				.. "wireless.1.ssid=openuf-test\nwireless.1.parent=radio0\nwireless.1.security=none\n"
			local radio_table, vap_table = inform._parse_wifi_system_cfg(sys_cfg)

			assert_eq(#radio_table, 2, "two radios parsed")
			assert_eq(radio_table[1].name, "radio0", "radio 1 name from phyname")
			assert_eq(radio_table[1].channel, "auto",
				"channel=auto passes through verbatim (UCI auto -> hostapd ACS; nil would strand a stale fixed channel)")
			assert_eq(radio_table[1].tx_power, "auto",
				"txpower=auto passes through as a sentinel (rf_config deletes the UCI option for it)")
			assert_eq(radio_table[2].name, "radio1", "radio 2 name from phyname")
			assert_eq(radio_table[2].channel, 36, "explicit channel parsed as a number")
			assert_eq(radio_table[2].tx_power, 17, "explicit tx_power parsed as a number")

			assert_eq(#vap_table, 1, "one vap parsed (only wireless.1.* present)")
			assert_eq(vap_table[1].ssid, "openuf-test", "ssid from wireless.1.ssid")
			assert_eq(vap_table[1].radio, "radio0", "radio from wireless.1.parent")
			assert_eq(vap_table[1].security, "wpa2", "security derived from aaa.1.wpa=2")
			assert_eq(vap_table[1].x_passphrase, "TestPass123", "passphrase from aaa.1.wpa.psk")
			assert_eq(vap_table[1].wlanconf_id, "6a540dd2ffb26b8537ec967d",
				"wlanconf id from aaa.1.id (echoed back as vap_table[].id; without it the controller drops the vap)")
			assert_eq(vap_table[1].fast_roaming_enabled, false, "ft.status=disabled -> fast roaming off")
			assert_eq(vap_table[1].vlan_enabled, false, "no br.devname suffix -> vlan not enabled")
			assert_eq(vap_table[1].vlan, nil, "no vlan id without a tagged br.devname")
		end
	},
	{
		name = "inform packet: _parse_wifi_system_cfg extracts VLAN id from a tagged br.devname",
		fn = function()
			-- Real captured shape (PROTOCOL-VALIDATION.md, feature matrix:
			-- VLAN-tagged network): assigning a WiFi network to a
			-- VLAN-tagged network changes aaa.<n>.br.devname
			-- from "br0" to "br0.<vlan>" -- the only field that carries the
			-- VLAN id in this wire format (no separate vap->network join).
			local sys_cfg = "aaa.1.ssid=openuf-test\naaa.1.wpa=2\naaa.1.wpa.psk=TestPass123\n"
				.. "aaa.1.br.devname=br0.20\n"
				.. "wireless.1.ssid=openuf-test\nwireless.1.parent=radio0\n"
			local _, vap_table = inform._parse_wifi_system_cfg(sys_cfg)
			assert_eq(#vap_table, 1, "one vap parsed")
			assert_eq(vap_table[1].vlan_enabled, true, "tagged br.devname enables vlan")
			assert_eq(vap_table[1].vlan, 20, "vlan id parsed from br0.20")
		end
	},
	{
		name = "inform packet: _parse_wifi_system_cfg extracts minrssi from stamgr.<n> onto radio_table",
		fn = function()
			-- Real captured shape (2026-07-14): "Minimum RSSI" lives under
			-- Devices -> [AP] -> Radios, per-radio (not per-SSID) -- a new
			-- stamgr.<n> section, indexed the same as radio.<n>, entirely
			-- separate from aaa.<n>/wireless.<n>. minrssi.rssi is NOT plain
			-- dBm (UI "-80 dBm" captured as wire value 15) -- parsing keeps
			-- the raw wire units; conversion happens later where a live
			-- noise-floor reading exists.
			local sys_cfg = "radio.1.phyname=radio0\nradio.1.channel=auto\nradio.1.txpower=auto\n"
				.. "stamgr.1.status=true\nstamgr.1.radio=ng\n"
				.. "stamgr.1.minrssi.status=true\nstamgr.1.minrssi.rssi=15\n"
				.. "stamgr.1.loadbalance.status=false\n"
				.. "radio.2.phyname=radio1\nradio.2.channel=36\nradio.2.txpower=17\n"
			local radio_table = inform._parse_wifi_system_cfg(sys_cfg)
			assert_eq(#radio_table, 2, "two radios parsed")
			assert_eq(radio_table[1].min_rssi_enabled, true, "radio0 minrssi enabled")
			assert_eq(radio_table[1].min_rssi, 15, "radio0 minrssi raw wire value (not dBm)")
			-- Explicit false, not nil: an absent stamgr block is the wire's
			-- disable signal, and nil would let a stale minrssi_enabled=1
			-- survive in UCI (rf_config skips nil), keeping the deauth
			-- enforcement running after the user turned the feature off.
			assert_eq(radio_table[2].min_rssi_enabled, false, "radio1 has no stamgr block -> explicitly off")
			assert_eq(radio_table[2].min_rssi, nil, "radio1 has no minrssi value")
		end
	},
	{
		name = "inform packet: disabling Minimum RSSI clears the UCI flag (parse -> apply, two pushes)",
		fn = function()
			-- Mutation test for the stale-enforcement bug: push #1 enables
			-- Minimum RSSI, push #2's blob has no stamgr block (the wire's
			-- disable convention). Before the fix, push #2 parsed to nil,
			-- rf_config skipped the write, and UCI kept minrssi_enabled=1 --
			-- so openUF kept one-shot-deauthing weak clients forever.
			local ucihelper, db = new_apply_env()
			local on_blob = "radio.1.phyname=radio0\nradio.1.channel=6\n"
				.. "stamgr.1.status=true\nstamgr.1.radio=ng\n"
				.. "stamgr.1.minrssi.status=true\nstamgr.1.minrssi.rssi=15\n"
			local off_blob = "radio.1.phyname=radio0\nradio.1.channel=6\n"

			local rt, vt = inform._parse_wifi_system_cfg(on_blob)
			ucihelper.apply_config({radio_table = rt, vap_table = vt}, nil)
			assert_eq(db.wireless.radio0.minrssi_enabled, "1", "push 1: enforcement enabled")
			assert_eq(db.wireless.radio0.minrssi_rssi, "15", "push 1: raw threshold stored")
			assert_eq(db.wireless.radio0.rssi_reject_assoc_rssi, "-77",
				"push 1: hostapd refuses association below -80 + 3 dBm")
			assert_eq(db.wireless.radio0.rssi_ignore_probe_request, "-77",
				"push 1: and ignores probes there")

			rt, vt = inform._parse_wifi_system_cfg(off_blob)
			ucihelper.apply_config({radio_table = rt, vap_table = vt}, nil)
			assert_eq(db.wireless.radio0.minrssi_enabled, "0",
				"push 2 (stamgr absent): enforcement flag explicitly cleared")
			assert_nil(db.wireless.radio0.rssi_reject_assoc_rssi, "push 2: refusal removed")
			assert_nil(db.wireless.radio0.rssi_ignore_probe_request, "push 2: probe filter removed")
			assert_nil(db.wireless.radio0.openuf_minrssi, "push 2: stamp removed")
		end
	},
	{
		name = "inform packet: _parse_wifi_system_cfg reads Max Clients from stamgr.<n>.loadbalance.*",
		fn = function()
			-- Shape from the 10.6.106 generator (VAZShipWTNxlo, decompiled):
			-- one stamgr.<n> block per radio, indexed like radio.<n>, emitted
			-- when minrssi OR loadbalance is on, always carrying
			-- loadbalance.status "true"/"false" and loadbalance.maxsta.
			-- radio0: Max Clients alone (minrssi off but its keys present);
			-- radio1: Minimum RSSI alone, maxsta still sent -- the status,
			-- not the count's presence, is the discriminator.
			local sys_cfg = "radio.1.phyname=radio0\nradio.1.channel=6\n"
				.. "stamgr.1.status=true\nstamgr.1.radio=ng\n"
				.. "stamgr.1.minrssi.status=false\nstamgr.1.minrssi.rssi=0\n"
				.. "stamgr.1.loadbalance.status=true\nstamgr.1.loadbalance.maxsta=30\n"
				.. "radio.2.phyname=radio1\nradio.2.channel=36\n"
				.. "stamgr.2.status=true\nstamgr.2.radio=na\n"
				.. "stamgr.2.minrssi.status=true\nstamgr.2.minrssi.rssi=15\n"
				.. "stamgr.2.loadbalance.status=false\nstamgr.2.loadbalance.maxsta=50\n"
			local rt = inform._parse_wifi_system_cfg(sys_cfg)
			assert_eq(rt[1].max_sta, 30, "radio0: Max Clients 30")
			assert_eq(rt[1].min_rssi_enabled, false, "radio0: minrssi off despite the block")
			assert_eq(rt[2].max_sta, false, "radio1: loadbalance.status=false -> explicit no limit")
			assert_eq(rt[2].min_rssi_enabled, true, "radio1: minrssi on")

			-- No block at all, and status=true with no/garbage count (the
			-- generator drops the maxsta line when the radio holds none):
			-- all explicit false, never nil.
			rt = inform._parse_wifi_system_cfg("radio.1.phyname=radio0\n"
				.. "radio.2.phyname=radio1\nstamgr.2.status=true\n"
				.. "stamgr.2.loadbalance.status=true\n"
				.. "radio.3.phyname=radio2\nstamgr.3.status=true\n"
				.. "stamgr.3.loadbalance.status=true\nstamgr.3.loadbalance.maxsta=0\n")
			assert_eq(rt[1].max_sta, false, "no stamgr block -> no limit")
			assert_eq(rt[2].max_sta, false, "status=true without a count -> no limit")
			assert_eq(rt[3].max_sta, false, "maxsta=0 -> no limit")
		end
	},
	{
		name = "inform packet: Max Clients (Load balance) is kept as loadbalance_maxsta and torn down (parse -> apply)",
		fn = function()
			local ucihelper, db = new_apply_env()
			local on_blob = "radio.1.phyname=radio0\nradio.1.channel=6\n"
				.. "stamgr.1.status=true\nstamgr.1.radio=ng\n"
				.. "stamgr.1.minrssi.status=false\nstamgr.1.minrssi.rssi=0\n"
				.. "stamgr.1.loadbalance.status=true\nstamgr.1.loadbalance.maxsta=30\n"
				.. "radio.2.phyname=radio1\nradio.2.channel=36\n"
			local rt, vt = inform._parse_wifi_system_cfg(on_blob)
			ucihelper.apply_config({radio_table = rt, vap_table = vt}, nil)
			-- Kept for report.lua's kick; nothing refuses an association, as
			-- on UniFi firmware, so hostapd's maxassoc is not written.
			assert_eq(db.wireless.radio0.loadbalance_maxsta, "30", "push 1: radio0 cap kept")
			assert_eq(db.wireless.radio0.maxassoc, nil, "push 1: no hostapd limit")
			assert_eq(db.wireless.radio1.loadbalance_maxsta, nil, "push 1: radio1 untouched")

			-- A hand-set limit survives; one an older openUF stamped does not.
			db.wireless.radio1.maxassoc = "64"
			db.wireless.radio0.maxassoc = "30"
			db.wireless.radio0.openuf_maxassoc = "1"

			-- Push 2: the explicit off (status=false, block still present for minrssi).
			rt, vt = inform._parse_wifi_system_cfg("radio.1.phyname=radio0\nradio.1.channel=6\n"
				.. "stamgr.1.status=true\nstamgr.1.radio=ng\n"
				.. "stamgr.1.minrssi.status=true\nstamgr.1.minrssi.rssi=15\n"
				.. "stamgr.1.loadbalance.status=false\nstamgr.1.loadbalance.maxsta=30\n"
				.. "radio.2.phyname=radio1\nradio.2.channel=36\n")
			ucihelper.apply_config({radio_table = rt, vap_table = vt}, nil)
			assert_eq(db.wireless.radio0.loadbalance_maxsta, nil, "push 2: radio0 cap torn down")
			assert_eq(db.wireless.radio0.maxassoc, nil, "push 2: the old stamped maxassoc removed")
			assert_eq(db.wireless.radio0.openuf_maxassoc, nil, "push 2: marker cleared")
			assert_eq(db.wireless.radio1.maxassoc, "64", "push 2: hand-set limit on radio1 kept")

			-- Push 3 re-enables, push 4 drops the whole block: also off.
			rt, vt = inform._parse_wifi_system_cfg(on_blob)
			ucihelper.apply_config({radio_table = rt, vap_table = vt}, nil)
			assert_eq(db.wireless.radio0.loadbalance_maxsta, "30", "push 3: cap back")
			rt, vt = inform._parse_wifi_system_cfg("radio.1.phyname=radio0\nradio.1.channel=6\n")
			ucihelper.apply_config({radio_table = rt, vap_table = vt}, nil)
			assert_eq(db.wireless.radio0.loadbalance_maxsta, nil, "push 4 (stamgr absent): cap torn down")
		end
	},
	{
		name = "inform packet: rf_config without opts leaves maxassoc alone",
		fn = function()
			local ucihelper, db = new_apply_env()
			db.wireless.radio0.maxassoc = "30"
			db.wireless.radio0.openuf_maxassoc = "1"
			ucihelper.rf_config("radio0", nil, 6)
			assert_eq(db.wireless.radio0.maxassoc, "30", "no opts: not read as 'limit off'")
		end
	},
	{
		name = "inform packet: _parse_wifi_system_cfg maps radio.<n>.ieee_mode onto htmode",
		fn = function()
			-- CONFIRMED live 2026-07-18: a stock dual-band AP sends
			-- 11nght20 on 2.4GHz and 11naht40 on 5GHz, and flipping the
			-- per-device "2.4 GHz Channel Width" to 40 changes exactly this
			-- key to 11nght40. It is the wire's only channel-width signal.
			local sys_cfg = "radio.1.phyname=radio0\nradio.1.channel=auto\n"
				.. "radio.1.ieee_mode=11nght20\n"
				.. "radio.2.phyname=radio1\nradio.2.channel=36\n"
				.. "radio.2.ieee_mode=11naht40\n"
			-- Hardware capabilities unknown (no `iw`): the token is read
			-- literally, which is the conservative fallback, not the answer.
			local radio_table = with_best_phy(nil, function()
				return inform._parse_wifi_system_cfg(sys_cfg)
			end)
			assert_eq(radio_table[1].htmode, "HT20", "11nght20 -> HT20")
			assert_eq(radio_table[2].htmode, "HT40", "11naht40 -> HT40")
		end
	},
	{
		name = "inform packet: a plain 'ht' ieee_mode takes the band's real PHY, not 802.11n",
		fn = function()
			-- The wire's vocabulary is Atheros-era -- the same push names the
			-- VAPs ath0/ath1/ath2 -- and "11naht40" is all a real controller
			-- ever sends, to a real U6-InWall as much as to us. It carries the
			-- BAND and the WIDTH; the PHY generation is the device's own
			-- business. Reading the "ht" literally pinned an 802.11ax radio to
			-- 802.11n forever: confirmed live on an AX3000T whose 5GHz radio
			-- came up HT40 on hardware that does HE160 (and runs HE40 fine).
			local sys_cfg = "radio.1.phyname=radio0\nradio.1.ieee_mode=11nght20\n"
				.. "radio.2.phyname=radio1\nradio.2.ieee_mode=11naht40\n"
			local t = with_best_phy({ng = "HE", na = "HE"}, function()
				return inform._parse_wifi_system_cfg(sys_cfg)
			end)
			assert_eq(t[1].htmode, "HE20", "the 2.4GHz radio runs HE at the pushed width")
			assert_eq(t[2].htmode, "HE40", "and so does the 5GHz one")

			-- The width always comes from the wire, never from the hardware:
			-- this is a PHY upgrade, not a widening.
			local wide = with_best_phy({na = "EHT"}, function()
				return inform._parse_wifi_system_cfg(
					"radio.1.phyname=radio0\nradio.1.ieee_mode=11naht20\n")
			end)
			assert_eq(wide[1].htmode, "EHT20", "40 was not asked for, so 20 it stays")

			-- An HT-only radio is unchanged, which is the whole reason this
			-- was invisible until 802.11ax hardware arrived.
			local legacy = with_best_phy({ng = "HT", na = "HT"}, function()
				return inform._parse_wifi_system_cfg(sys_cfg)
			end)
			assert_eq(legacy[2].htmode, "HT40", "an n-only radio still gets HT40")
		end
	},
	{
		name = "inform packet: _parse_wifi_system_cfg maps 11ac/11ax/11be ieee_mode tokens",
		fn = function()
			-- An explicit PHY token is honoured as written, even when the
			-- hardware could do better: only the bare "ht" default is treated
			-- as "the wire is not saying".
			local cases = {
				["11acvht80"] = "VHT80",
				["11axhe80"]  = "HE80",
				["11axhe160"] = "HE160",
				["11beeht320"] = "EHT320",
			}
			for token, expected in pairs(cases) do
				local sys_cfg = "radio.1.phyname=radio0\nradio.1.ieee_mode=" .. token .. "\n"
				-- "any": the stub answers EHT whatever it is asked, so this
				-- cannot pass just because the capability lookup missed.
				local radio_table = with_best_phy("any", function()
					return inform._parse_wifi_system_cfg(sys_cfg)
				end)
				assert_eq(radio_table[1].htmode, expected, token .. " -> " .. expected)
			end
		end
	},
	{
		name = "inform packet: _parse_wifi_system_cfg leaves htmode nil for absent/garbage ieee_mode",
		fn = function()
			-- nil means "leave the radio's current width alone", the same
			-- convention txpower=auto uses (channel=auto instead passes through
			-- verbatim to engage ACS). Garbage must never reach UCI as an
			-- htmode value.
			local absent = inform._parse_wifi_system_cfg("radio.1.phyname=radio0\n")
			assert_eq(absent[1].htmode, nil, "no ieee_mode key -> nil")
			for _, token in ipairs({ "auto", "11ng", "11nght", "nght20", "11nght33", "" }) do
				local t = inform._parse_wifi_system_cfg(
					"radio.1.phyname=radio0\nradio.1.ieee_mode=" .. token .. "\n")
				assert_eq(t[1].htmode, nil, "unrecognized ieee_mode '" .. token .. "' -> nil")
			end
		end
	},
	{
		name = "inform packet: _parse_wifi_system_cfg parses wireless.<n>.iot/qbssload (Force WiFi 4)",
		fn = function()
			-- CONFIRMED live 2026-07-18: "Force WiFi 4 Mode" (IoT
			-- Optimization) emits both keys together on the WLAN's 2.4GHz
			-- wireless.<n> entry; they are absent entirely when it is off.
			local sys_cfg = "aaa.1.ssid=openuf-test\naaa.1.wpa=2\n"
				.. "wireless.1.ssid=openuf-test\nwireless.1.parent=radio0\n"
				.. "wireless.1.iot=enabled\nwireless.1.qbssload=disabled\n"
			local _, vap_table = inform._parse_wifi_system_cfg(sys_cfg)
			assert_eq(vap_table[1].iot, true, "iot=enabled -> true")
			assert_eq(vap_table[1].qbssload, false, "qbssload=disabled -> false")
		end
	},
	{
		name = "inform packet: _parse_wifi_system_cfg leaves iot/qbssload nil when absent",
		fn = function()
			local sys_cfg = "aaa.1.ssid=openuf-test\naaa.1.wpa=2\n"
				.. "wireless.1.ssid=openuf-test\nwireless.1.parent=radio0\n"
			local _, vap_table = inform._parse_wifi_system_cfg(sys_cfg)
			assert_eq(vap_table[1].iot, nil, "no iot key -> nil")
			assert_eq(vap_table[1].qbssload, nil, "no qbssload key -> nil")
		end
	},
	{
		name = "inform packet: _parse_wifi_system_cfg parses aaa.<n>.bss_transition",
		fn = function()
			local sys_cfg = "aaa.1.ssid=openuf-test\naaa.1.wpa=2\naaa.1.bss_transition=1\n"
				.. "wireless.1.ssid=openuf-test\nwireless.1.parent=radio0\n"
			local _, vap_table = inform._parse_wifi_system_cfg(sys_cfg)
			assert_eq(vap_table[1].bss_transition, true, "bss_transition=1 -> true")
		end
	},
	{
		name = "inform packet: _parse_wifi_system_cfg parses aaa.<n>.bss_transition=0 as false",
		fn = function()
			local sys_cfg = "aaa.1.ssid=openuf-test\naaa.1.wpa=2\naaa.1.bss_transition=0\n"
				.. "wireless.1.ssid=openuf-test\nwireless.1.parent=radio0\n"
			local _, vap_table = inform._parse_wifi_system_cfg(sys_cfg)
			assert_eq(vap_table[1].bss_transition, false, "bss_transition=0 -> false")
		end
	},
	{
		name = "inform packet: _parse_wifi_system_cfg leaves bss_transition nil when absent",
		fn = function()
			local sys_cfg = "aaa.1.ssid=openuf-test\naaa.1.wpa=2\n"
				.. "wireless.1.ssid=openuf-test\nwireless.1.parent=radio0\n"
			local _, vap_table = inform._parse_wifi_system_cfg(sys_cfg)
			assert_eq(vap_table[1].bss_transition, nil, "no bss_transition key -> nil")
		end
	},
	{
		name = "inform packet: _parse_wifi_system_cfg reads wireless.<n>.dtim_period regardless of Auto/Custom",
		fn = function()
			-- CONFIRMED live 2026-07-15: wireless.<n>.dtim_period is always a
			-- plain int on the wire, whether the WLAN's DTIM toggle is left
			-- on Auto or set to Custom -- there is no separate dtim_mode/
			-- dtim_ng/dtim_na key at all (an earlier version of this parser
			-- guessed such a scheme and was wrong).
			local sys_cfg = "aaa.1.ssid=openuf-test\naaa.1.wpa=2\n"
				.. "wireless.1.ssid=openuf-test\nwireless.1.parent=radio0\nwireless.1.dtim_period=1\n"
			local _, vap_table = inform._parse_wifi_system_cfg(sys_cfg)
			assert_eq(vap_table[1].dtim_period, 1, "dtim_period read directly from wireless.1.dtim_period")
		end
	},
	{
		name = "inform packet: _parse_wifi_system_cfg reads a custom wireless.<n>.dtim_period on radio1 (5GHz)",
		fn = function()
			local sys_cfg = "aaa.1.ssid=openuf-test\naaa.1.wpa=2\n"
				.. "wireless.1.ssid=openuf-test\nwireless.1.parent=radio1\nwireless.1.dtim_period=9\n"
			local _, vap_table = inform._parse_wifi_system_cfg(sys_cfg)
			assert_eq(vap_table[1].dtim_period, 9, "custom dtim_period read regardless of band")
		end
	},
	{
		name = "inform packet: _parse_wifi_system_cfg leaves dtim_period nil when absent",
		fn = function()
			local sys_cfg = "aaa.1.ssid=openuf-test\naaa.1.wpa=2\n"
				.. "wireless.1.ssid=openuf-test\nwireless.1.parent=radio0\n"
			local _, vap_table = inform._parse_wifi_system_cfg(sys_cfg)
			assert_eq(vap_table[1].dtim_period, nil, "no dtim_period key -> nil")
		end
	},
	{
		name = "inform packet: _parse_wifi_system_cfg parses aaa.<n>.pmf.status/mode (802.11w)",
		fn = function()
			-- CONFIRMED live 2026-07-18 (Humans+IoT validation): a WPA2/WPA3
			-- mixed WLAN's PMF-optional intent rides these two fields.
			local sys_cfg = "aaa.1.ssid=openuf-test\naaa.1.wpa=2\n"
				.. "aaa.1.pmf.status=enabled\naaa.1.pmf.mode=1\n"
				.. "wireless.1.ssid=openuf-test\nwireless.1.parent=radio0\n"
			local _, vap_table = inform._parse_wifi_system_cfg(sys_cfg)
			assert_eq(vap_table[1].pmf_status, "enabled", "pmf.status read verbatim")
			assert_eq(vap_table[1].pmf_mode, 1, "pmf.mode parsed as int")
		end
	},
	{
		name = "inform packet: _parse_wifi_system_cfg parses pmf.status=disabled/mode=0",
		fn = function()
			local sys_cfg = "aaa.1.ssid=openuf-test\naaa.1.wpa=2\n"
				.. "aaa.1.pmf.status=disabled\naaa.1.pmf.mode=0\n"
				.. "wireless.1.ssid=openuf-test\nwireless.1.parent=radio0\n"
			local _, vap_table = inform._parse_wifi_system_cfg(sys_cfg)
			assert_eq(vap_table[1].pmf_status, "disabled", "pmf.status=disabled")
			assert_eq(vap_table[1].pmf_mode, 0, "pmf.mode=0")
		end
	},
	{
		name = "inform packet: _parse_wifi_system_cfg leaves pmf fields nil when absent",
		fn = function()
			local sys_cfg = "aaa.1.ssid=openuf-test\naaa.1.wpa=2\n"
				.. "wireless.1.ssid=openuf-test\nwireless.1.parent=radio0\n"
			local _, vap_table = inform._parse_wifi_system_cfg(sys_cfg)
			assert_eq(vap_table[1].pmf_status, nil, "no pmf.status -> nil")
			assert_eq(vap_table[1].pmf_mode, nil, "no pmf.mode -> nil")
		end
	},
	{
		name = "inform packet: _parse_wifi_system_cfg parses wireless.<n>.mcast.enhance=1",
		fn = function()
			-- Real key lives on the wireless.<n> block (like dtim_period);
			-- the "\nwireless." dump text once misread as an "nwireless"
			-- section is just the escaped newline before the wireless key.
			local sys_cfg = "aaa.1.ssid=openuf-test\naaa.1.wpa=2\n"
				.. "wireless.1.ssid=openuf-test\nwireless.1.parent=radio0\n"
				.. "wireless.1.mcast.enhance=1\nwireless.1.mcastrate=auto\n"
			local _, vap_table = inform._parse_wifi_system_cfg(sys_cfg)
			assert_eq(vap_table[1].mcast_enhance, true, "mcast.enhance=1 -> true")
		end
	},
	{
		name = "inform packet: _parse_wifi_system_cfg parses wireless.<n>.mcast.enhance=0 as false",
		fn = function()
			local sys_cfg = "aaa.1.ssid=openuf-test\naaa.1.wpa=2\n"
				.. "wireless.1.ssid=openuf-test\nwireless.1.parent=radio0\n"
				.. "wireless.1.mcast.enhance=0\n"
			local _, vap_table = inform._parse_wifi_system_cfg(sys_cfg)
			assert_eq(vap_table[1].mcast_enhance, false, "mcast.enhance=0 -> false")
		end
	},
	{
		name = "inform packet: _parse_wifi_system_cfg leaves mcast_enhance nil when absent",
		fn = function()
			local sys_cfg = "aaa.1.ssid=openuf-test\naaa.1.wpa=2\n"
				.. "wireless.1.ssid=openuf-test\nwireless.1.parent=radio0\n"
			local _, vap_table = inform._parse_wifi_system_cfg(sys_cfg)
			assert_eq(vap_table[1].mcast_enhance, nil, "no mcast.enhance key -> nil")
		end
	},
	{
		name = "inform packet: _parse_wifi_system_cfg parses aaa.<n>.proxy_arp",
		fn = function()
			local sys_cfg = "aaa.1.ssid=openuf-test\naaa.1.wpa=2\naaa.1.proxy_arp=enabled\n"
				.. "wireless.1.ssid=openuf-test\nwireless.1.parent=radio0\n"
			local _, vap_table = inform._parse_wifi_system_cfg(sys_cfg)
			assert_eq(vap_table[1].proxy_arp, true, "proxy_arp=enabled -> true")
		end
	},
	{
		name = "inform packet: _parse_wifi_system_cfg parses aaa.<n>.proxy_arp=disabled as false",
		fn = function()
			local sys_cfg = "aaa.1.ssid=openuf-test\naaa.1.wpa=2\naaa.1.proxy_arp=disabled\n"
				.. "wireless.1.ssid=openuf-test\nwireless.1.parent=radio0\n"
			local _, vap_table = inform._parse_wifi_system_cfg(sys_cfg)
			assert_eq(vap_table[1].proxy_arp, false, "proxy_arp=disabled -> false")
		end
	},
	{
		name = "inform packet: _parse_wifi_system_cfg leaves proxy_arp nil when absent",
		fn = function()
			local sys_cfg = "aaa.1.ssid=openuf-test\naaa.1.wpa=2\n"
				.. "wireless.1.ssid=openuf-test\nwireless.1.parent=radio0\n"
			local _, vap_table = inform._parse_wifi_system_cfg(sys_cfg)
			assert_eq(vap_table[1].proxy_arp, nil, "no proxy_arp key -> nil")
		end
	},
	{
		name = "inform packet: _parse_wifi_system_cfg parses wireless.<n>.l2_isolation",
		fn = function()
			local sys_cfg = "aaa.1.ssid=openuf-test\naaa.1.wpa=2\n"
				.. "wireless.1.ssid=openuf-test\nwireless.1.parent=radio0\n"
				.. "wireless.1.l2_isolation=enabled\n"
			local _, vap_table = inform._parse_wifi_system_cfg(sys_cfg)
			assert_eq(vap_table[1].l2_isolation, true, "l2_isolation=enabled -> true")
		end
	},
	{
		name = "inform packet: _parse_wifi_system_cfg parses l2_isolation=disabled as false",
		fn = function()
			local sys_cfg = "aaa.1.ssid=openuf-test\naaa.1.wpa=2\n"
				.. "wireless.1.ssid=openuf-test\nwireless.1.parent=radio0\n"
				.. "wireless.1.l2_isolation=disabled\n"
			local _, vap_table = inform._parse_wifi_system_cfg(sys_cfg)
			assert_eq(vap_table[1].l2_isolation, false, "l2_isolation=disabled -> false")
		end
	},
	{
		name = "inform packet: _parse_wifi_system_cfg leaves l2_isolation nil when absent",
		fn = function()
			local sys_cfg = "aaa.1.ssid=openuf-test\naaa.1.wpa=2\n"
				.. "wireless.1.ssid=openuf-test\nwireless.1.parent=radio0\n"
			local _, vap_table = inform._parse_wifi_system_cfg(sys_cfg)
			assert_eq(vap_table[1].l2_isolation, nil, "no l2_isolation key -> nil")
		end
	},
	{
		name = "inform packet: _parse_wifi_system_cfg parses wireless.<n>.hide_ssid",
		fn = function()
			-- Note the true/false vocabulary here, not enabled/disabled.
			local sys_cfg = "aaa.1.ssid=openuf-test\naaa.1.wpa=2\n"
				.. "wireless.1.ssid=openuf-test\nwireless.1.parent=radio0\n"
				.. "wireless.1.hide_ssid=true\n"
			local _, vap_table = inform._parse_wifi_system_cfg(sys_cfg)
			assert_eq(vap_table[1].hide_ssid, true, "hide_ssid=true -> true")
		end
	},
	{
		name = "inform packet: _parse_wifi_system_cfg parses hide_ssid=false as false",
		fn = function()
			local sys_cfg = "aaa.1.ssid=openuf-test\naaa.1.wpa=2\n"
				.. "wireless.1.ssid=openuf-test\nwireless.1.parent=radio0\n"
				.. "wireless.1.hide_ssid=false\n"
			local _, vap_table = inform._parse_wifi_system_cfg(sys_cfg)
			assert_eq(vap_table[1].hide_ssid, false, "hide_ssid=false -> false")
		end
	},
	{
		name = "inform packet: _parse_wifi_system_cfg leaves hide_ssid nil when absent",
		fn = function()
			local sys_cfg = "aaa.1.ssid=openuf-test\naaa.1.wpa=2\n"
				.. "wireless.1.ssid=openuf-test\nwireless.1.parent=radio0\n"
			local _, vap_table = inform._parse_wifi_system_cfg(sys_cfg)
			assert_eq(vap_table[1].hide_ssid, nil, "no hide_ssid key -> nil")
		end
	},
	{
		name = "inform packet: _parse_wifi_system_cfg parses the macacl MAC filter",
		fn = function()
			local sys_cfg = table.concat({
				"aaa.1.ssid=openuf-test", "aaa.1.wpa=2",
				"wireless.1.ssid=openuf-test", "wireless.1.parent=radio0",
				"wireless.1.devname=ath0",
				"macacl.status=enabled",
				"macacl.1.devname=ath0", "macacl.1.status=enabled",
				"macacl.1.acl.status=enabled", "macacl.1.acl.policy=allow",
				"macacl.1.acl.1.mac=02:11:22:33:44:55",
				"macacl.1.acl.1.status=enabled", "macacl.1.acl.1.type=user",
			}, "\n") .. "\n"
			local _, vap_table = inform._parse_wifi_system_cfg(sys_cfg)
			assert_eq(vap_table[1].mac_filter_policy, "allow", "policy parsed")
			assert_eq(vap_table[1].mac_filter_list[1], "02:11:22:33:44:55", "MAC collected")
		end
	},
	{
		name = "inform packet: _parse_wifi_system_cfg joins macacl on devname, not index",
		fn = function()
			-- The real wire numbers macacl blocks independently of wireless.<n>
			-- -- here the filtered vap is wireless.2/ath1 but its macacl block
			-- is macacl.1. An index-based implementation would misfile this
			-- onto the first vap.
			local sys_cfg = table.concat({
				"aaa.1.ssid=open-a", "aaa.1.wpa=2",
				"wireless.1.ssid=open-a", "wireless.1.parent=radio0",
				"wireless.1.devname=ath0",
				"aaa.2.ssid=open-b", "aaa.2.wpa=2",
				"wireless.2.ssid=open-b", "wireless.2.parent=radio0",
				"wireless.2.devname=ath1",
				"macacl.status=enabled",
				"macacl.1.devname=ath1", "macacl.1.status=enabled",
				"macacl.1.acl.status=enabled", "macacl.1.acl.policy=deny",
				"macacl.1.acl.1.mac=aa:bb:cc:dd:ee:ff",
				"macacl.1.acl.1.status=enabled", "macacl.1.acl.1.type=user",
			}, "\n") .. "\n"
			local _, vap_table = inform._parse_wifi_system_cfg(sys_cfg)
			assert_eq(vap_table[1].mac_filter_policy, nil, "unfiltered vap untouched")
			assert_eq(vap_table[2].mac_filter_policy, "deny", "filter landed on the ath1 vap")
			assert_eq(vap_table[2].mac_filter_list[1], "aa:bb:cc:dd:ee:ff", "its MAC too")
		end
	},
	{
		name = "inform packet: _parse_wifi_system_cfg sorts the MAC filter list",
		fn = function()
			-- <k> ordering is meaningless on the wire (same as bcfilt), so the
			-- list is sorted to stay comparable across pushes.
			local sys_cfg = table.concat({
				"aaa.1.ssid=openuf-test", "aaa.1.wpa=2",
				"wireless.1.ssid=openuf-test", "wireless.1.parent=radio0",
				"wireless.1.devname=ath0",
				"macacl.status=enabled",
				"macacl.1.devname=ath0", "macacl.1.status=enabled",
				"macacl.1.acl.status=enabled", "macacl.1.acl.policy=allow",
				"macacl.1.acl.1.mac=ff:ff:00:00:00:01",
				"macacl.1.acl.1.status=enabled", "macacl.1.acl.1.type=user",
				"macacl.1.acl.2.mac=00:00:00:00:00:02",
				"macacl.1.acl.2.status=enabled", "macacl.1.acl.2.type=user",
			}, "\n") .. "\n"
			local _, vap_table = inform._parse_wifi_system_cfg(sys_cfg)
			assert_eq(vap_table[1].mac_filter_list[1], "00:00:00:00:00:02", "sorted first")
			assert_eq(vap_table[1].mac_filter_list[2], "ff:ff:00:00:00:01", "sorted second")
		end
	},
	{
		name = "inform packet: _parse_wifi_system_cfg ignores a disabled macacl block",
		fn = function()
			local sys_cfg = table.concat({
				"aaa.1.ssid=openuf-test", "aaa.1.wpa=2",
				"wireless.1.ssid=openuf-test", "wireless.1.parent=radio0",
				"wireless.1.devname=ath0",
				"macacl.status=disabled",
				"macacl.1.devname=ath0", "macacl.1.status=disabled",
				"macacl.1.acl.status=enabled", "macacl.1.acl.policy=allow",
				"macacl.1.acl.1.mac=02:11:22:33:44:55",
				"macacl.1.acl.1.status=enabled", "macacl.1.acl.1.type=user",
			}, "\n") .. "\n"
			local _, vap_table = inform._parse_wifi_system_cfg(sys_cfg)
			assert_eq(vap_table[1].mac_filter_policy, nil, "disabled block -> no filter")
		end
	},
	{
		name = "inform packet: _parse_wifi_system_cfg ignores wireless.<n>.mac_acl decoys",
		fn = function()
			-- These keys are present on the real wire with the control OFF and
			-- must never be mistaken for the feature.
			local sys_cfg = table.concat({
				"aaa.1.ssid=openuf-test", "aaa.1.wpa=2",
				"wireless.1.ssid=openuf-test", "wireless.1.parent=radio0",
				"wireless.1.devname=ath0",
				"wireless.1.mac_acl.status=enabled",
				"wireless.1.mac_acl.policy=deny",
				"aaa.1.radius.macacl.status=disabled",
				"macacl.status=disabled",
			}, "\n") .. "\n"
			local _, vap_table = inform._parse_wifi_system_cfg(sys_cfg)
			assert_eq(vap_table[1].mac_filter_policy, nil, "decoy keys do not enable the filter")
		end
	},
	{
		name = "inform packet: _parse_wifi_system_cfg parses the qos speed limit",
		fn = function()
			local sys_cfg = table.concat({
				"aaa.1.ssid=openuf-test", "aaa.1.wpa=2",
				"wireless.1.ssid=openuf-test", "wireless.1.parent=radio0",
				"wireless.1.devname=ath0",
				"qos.status=enabled", "qos.mode=1",
				"qos.vap.1.devname=ath0", "qos.vap.1.id=1",
				"qos.vap.1.dwnlink.maxspeed=33000",
				"qos.vap.1.dwnlink.minspeed=33000",
				"qos.vap.1.uplink.1.devname=eth0",
				"qos.vap.1.uplink.1.maxspeed=17000",
				"qos.vap.1.uplink.1.minspeed=17000",
			}, "\n") .. "\n"
			local _, vap_table = inform._parse_wifi_system_cfg(sys_cfg)
			assert_eq(vap_table[1].ratelimit_down_kbps, 33000, "downlink kbps parsed")
			assert_eq(vap_table[1].ratelimit_up_kbps, 17000, "uplink kbps parsed")
		end
	},
	{
		name = "inform packet: _parse_wifi_system_cfg treats a minspeed-only qos block as unlimited",
		fn = function()
			-- The real wire emits a qos.vap block for EVERY vap. An unlimited
			-- one carries only minspeed, set to that radio's raw devspeed.
			-- Reading the block's existence as "limited" would cap every WLAN
			-- at its own PHY rate.
			local sys_cfg = table.concat({
				"aaa.1.ssid=openuf-test", "aaa.1.wpa=2",
				"wireless.1.ssid=openuf-test", "wireless.1.parent=radio0",
				"wireless.1.devname=ath0",
				"qos.status=enabled",
				"qos.vap.1.devname=ath0", "qos.vap.1.id=1",
				"qos.vap.1.dwnlink.minspeed=570",
				"qos.vap.1.uplink.1.devname=eth0",
				"qos.vap.1.uplink.1.minspeed=570",
			}, "\n") .. "\n"
			local _, vap_table = inform._parse_wifi_system_cfg(sys_cfg)
			assert_eq(vap_table[1].ratelimit_down_kbps, nil, "no maxspeed -> unlimited")
			assert_eq(vap_table[1].ratelimit_up_kbps, nil, "no maxspeed -> unlimited")
		end
	},
	{
		name = "inform packet: _parse_wifi_system_cfg joins qos on devname, not index",
		fn = function()
			-- Same hazard as macacl: qos.vap indices are their own sequence.
			local sys_cfg = table.concat({
				"aaa.1.ssid=open-a", "aaa.1.wpa=2",
				"wireless.1.ssid=open-a", "wireless.1.parent=radio0",
				"wireless.1.devname=ath0",
				"aaa.2.ssid=open-b", "aaa.2.wpa=2",
				"wireless.2.ssid=open-b", "wireless.2.parent=radio0",
				"wireless.2.devname=ath1",
				"qos.status=enabled",
				"qos.vap.1.devname=ath1",
				"qos.vap.1.dwnlink.maxspeed=12000",
			}, "\n") .. "\n"
			local _, vap_table = inform._parse_wifi_system_cfg(sys_cfg)
			assert_eq(vap_table[1].ratelimit_down_kbps, nil, "uncapped vap untouched")
			assert_eq(vap_table[2].ratelimit_down_kbps, 12000, "cap landed on the ath1 vap")
		end
	},
	{
		name = "inform packet: _parse_wifi_system_cfg collects the bcfilt allow-list",
		fn = function()
			-- The wire index is 1-based and does not follow the REST list's
			-- order, so the parser sorts -- assert the sorted result.
			local sys_cfg = "aaa.1.ssid=openuf-test\naaa.1.wpa=2\n"
				.. "wireless.1.ssid=openuf-test\nwireless.1.parent=radio0\n"
				.. "wireless.1.bcfilt.status=enabled\n"
				.. "wireless.1.bcfilt.1.mac=bb:bb:bb:bb:bb:bb\n"
				.. "wireless.1.bcfilt.1.status=enabled\n"
				.. "wireless.1.bcfilt.2.mac=aa:aa:aa:aa:aa:aa\n"
				.. "wireless.1.bcfilt.2.status=enabled\n"
			local _, vap_table = inform._parse_wifi_system_cfg(sys_cfg)
			local v = vap_table[1]
			assert_eq(v.bcfilt_enabled, true, "bcfilt.status=enabled -> true")
			assert_eq(#v.bcfilt_macs, 2, "both MACs collected")
			assert_eq(v.bcfilt_macs[1], "aa:aa:aa:aa:aa:aa", "sorted, not wire order")
			assert_eq(v.bcfilt_macs[2], "bb:bb:bb:bb:bb:bb", "sorted, not wire order")
		end
	},
	{
		name = "inform packet: _parse_wifi_system_cfg skips bcfilt entries that are not enabled",
		fn = function()
			local sys_cfg = "aaa.1.ssid=openuf-test\naaa.1.wpa=2\n"
				.. "wireless.1.ssid=openuf-test\nwireless.1.parent=radio0\n"
				.. "wireless.1.bcfilt.status=enabled\n"
				.. "wireless.1.bcfilt.1.mac=aa:aa:aa:aa:aa:aa\n"
				.. "wireless.1.bcfilt.1.status=disabled\n"
			local _, vap_table = inform._parse_wifi_system_cfg(sys_cfg)
			assert_eq(vap_table[1].bcfilt_macs, nil, "disabled entry not collected")
		end
	},
	{
		name = "inform packet: _parse_wifi_system_cfg handles the blocker on with an empty list",
		fn = function()
			-- Confirmed live: enabling the control with no excepted devices
			-- emits bcfilt.status and no entry keys at all.
			local sys_cfg = "aaa.1.ssid=openuf-test\naaa.1.wpa=2\n"
				.. "wireless.1.ssid=openuf-test\nwireless.1.parent=radio0\n"
				.. "wireless.1.bcfilt.status=enabled\n"
			local _, vap_table = inform._parse_wifi_system_cfg(sys_cfg)
			assert_eq(vap_table[1].bcfilt_enabled, true, "still enabled")
			assert_eq(vap_table[1].bcfilt_macs, nil, "no allow-list")
		end
	},
	{
		name = "inform packet: _parse_wifi_system_cfg leaves bcfilt fields nil when absent",
		fn = function()
			local sys_cfg = "aaa.1.ssid=openuf-test\naaa.1.wpa=2\n"
				.. "wireless.1.ssid=openuf-test\nwireless.1.parent=radio0\n"
			local _, vap_table = inform._parse_wifi_system_cfg(sys_cfg)
			assert_eq(vap_table[1].bcfilt_enabled, nil, "no bcfilt.status -> nil")
			assert_eq(vap_table[1].bcfilt_macs, nil, "no allow-list -> nil")
		end
	},
	{
		name = "inform packet: _parse_wifi_system_cfg parses the Minimum Data Rate keys",
		fn = function()
			local sys_cfg = "aaa.1.ssid=openuf-test\naaa.1.wpa=2\n"
				.. "wireless.1.ssid=openuf-test\nwireless.1.parent=radio0\n"
				.. "wireless.1.minrate_data=12000\nwireless.1.beacon_rate=12000\n"
				.. "wireless.1.minrate_cck_rates.status=false\n"
				.. "wireless.1.minrate_below_disable=true\n"
			local _, vap_table = inform._parse_wifi_system_cfg(sys_cfg)
			local v = vap_table[1]
			assert_eq(v.minrate_data, 12000, "minrate_data in kb/s")
			assert_eq(v.beacon_rate, 12000, "beacon_rate mirrors the floor")
			assert_eq(v.minrate_cck, false, "12 Mbps floor excludes CCK")
			assert_eq(v.minrate_below_disable, true, "advertising-rates sub-toggle")
		end
	},
	{
		name = "inform packet: _parse_wifi_system_cfg leaves Minimum Data Rate fields nil when absent",
		fn = function()
			-- The controller emits none of these when that band's Minimum Data
			-- Rate is off, which must leave the radio's rates untouched rather
			-- than reset to a default.
			local sys_cfg = "aaa.1.ssid=openuf-test\naaa.1.wpa=2\n"
				.. "wireless.1.ssid=openuf-test\nwireless.1.parent=radio0\n"
			local _, vap_table = inform._parse_wifi_system_cfg(sys_cfg)
			local v = vap_table[1]
			assert_eq(v.minrate_data, nil, "no minrate_data -> nil")
			assert_eq(v.beacon_rate, nil, "no beacon_rate -> nil")
			assert_eq(v.minrate_cck, nil, "no cck status -> nil")
			assert_eq(v.minrate_below_disable, nil, "no below_disable -> nil")
		end
	},
	{
		-- End-to-end producer/consumer link test. Every other WiFi-field test
		-- checks ONE side: the parse tests assert on _parse_wifi_system_cfg's
		-- output, the ucihelper tests hand-build a vap_table and assert on UCI.
		-- Both keep passing if the two sides disagree on a field NAME (parse
		-- emits vap.proxy_arp, apply_config reads vap.proxyarp) -- which is the
		-- exact shape of bug this codebase has hit repeatedly (channel width,
		-- multicast enhancement, minimum RSSI: all parsed by nothing or applied
		-- from nothing, all invisible to per-side tests). This drives a real
		-- system_cfg blob all the way through to UCI so a rename on either side
		-- fails here.
		name = "inform packet: system_cfg -> parse -> apply_config reaches UCI (producer/consumer link)",
		fn = function()
			local ucihelper, db = new_apply_env()

			local sys_cfg = table.concat({
				"aaa.1.ssid=openuf-test", "aaa.1.wpa=2",
				"aaa.1.wpa.key.1.mgmt=WPA-PSK", "aaa.1.wpa.psk=hunter22",
				"aaa.1.proxy_arp=enabled",
				"wireless.1.ssid=openuf-test", "wireless.1.parent=radio0",
				"wireless.1.l2_isolation=enabled",
				"wireless.1.hide_ssid=true", "wireless.1.devname=ath0",
				"macacl.status=enabled",
				"macacl.1.devname=ath0", "macacl.1.status=enabled",
				"macacl.1.acl.status=enabled", "macacl.1.acl.policy=allow",
				"macacl.1.acl.1.mac=02:11:22:33:44:55",
				"macacl.1.acl.1.status=enabled", "macacl.1.acl.1.type=user",
				"qos.status=enabled",
				"qos.vap.1.devname=ath0",
				"qos.vap.1.dwnlink.maxspeed=33000",
				"qos.vap.1.uplink.1.maxspeed=17000",
				"wireless.1.minrate_data=12000", "wireless.1.beacon_rate=12000",
				"wireless.1.minrate_cck_rates.status=false",
				"wireless.1.minrate_below_disable=true",
				"radio.1.phyname=radio0", "radio.1.channel=6",
			}, "\n") .. "\n"

			local radio_table, vap_table = inform._parse_wifi_system_cfg(sys_cfg)
			ucihelper.apply_config({radio_table = radio_table, vap_table = vap_table}, nil)

			-- The hyphen is sanitized to "_": a UCI section name may only
			-- contain [A-Za-z0-9_], and libuci discards anything else without
			-- reporting an error. Because the name had to be altered, a short
			-- hash of the ORIGINAL SSID is appended, so two SSIDs differing
			-- only in punctuation cannot collapse onto one section.
			-- Bracket syntax, not a dotted key.
			local section = "openuf_radio0_openuf_test_"
				.. ucihelper.derive_mobility_domain("openuf-test")
			local s = db.wireless and db.wireless[section]
			assert_true(s ~= nil, "vap section created from a real system_cfg blob")
			assert_eq(s.proxy_arp, "1", "aaa.<n>.proxy_arp reached UCI proxy_arp")
			assert_eq(s.isolate, "1", "wireless.<n>.l2_isolation reached UCI isolate")
			assert_eq(s.hidden, "1", "wireless.<n>.hide_ssid reached UCI hidden")
			assert_eq(s.macfilter, "allow", "macacl.<m>.acl.policy reached UCI macfilter")
			assert_eq(s.maclist[1], "02:11:22:33:44:55", "macacl MAC reached UCI maclist")
			assert_eq(s.openuf_ratelimit_down, "33000", "qos.vap maxspeed reached UCI")
			assert_eq(s.openuf_ratelimit_up, "17000", "qos.vap uplink maxspeed reached UCI")

			-- Minimum Data Rate lands on the RADIO section, not the vap.
			local r = db.wireless.radio0
			assert_true(r ~= nil, "radio section created")
			assert_eq(r.basic_rate[1], "12000", "minrate_data reached UCI basic_rate")
			assert_eq(r.legacy_rates, "0", "cck status reached UCI legacy_rates")
			assert_eq(r.beacon_rate, "120", "beacon_rate converted to 100-kbps units")
		end
	},
	{
		-- "Lock to Access Point" (10.6.106 macAclService): every AP but the
		-- client's own gets the client as a lock2ap entry of each WLAN's
		-- macacl block, under policy deny when the WLAN has no MAC filter of
		-- its own; a WLAN with neither is left out of the block, which is how
		-- an unlock arrives.
		name = "inform packet: a Lock to Access Point push denies the client here, and its absence lifts it",
		fn = function()
			local ucihelper, db = new_apply_env()
			local head = {
				"aaa.1.ssid=openuf-test", "aaa.1.wpa=2",
				"aaa.1.wpa.key.1.mgmt=WPA-PSK", "aaa.1.wpa.psk=hunter22",
				"wireless.1.ssid=openuf-test", "wireless.1.parent=radio0",
				"wireless.1.devname=ath0",
				"radio.1.phyname=radio0", "radio.1.channel=6",
			}
			local function push(lines)
				local all = {}
				for _, l in ipairs(head) do all[#all + 1] = l end
				for _, l in ipairs(lines) do all[#all + 1] = l end
				local radio_table, vap_table = inform._parse_wifi_system_cfg(table.concat(all, "\n") .. "\n")
				ucihelper.apply_config({radio_table = radio_table, vap_table = vap_table}, nil)
				return db.wireless["openuf_radio0_openuf_test_" .. ucihelper.derive_mobility_domain("openuf-test")]
			end
			local s = push({
				"macacl.status=enabled",
				"macacl.1.status=enabled", "macacl.1.devname=ath0",
				"macacl.1.acl.status=enabled", "macacl.1.acl.policy=deny",
				"macacl.1.acl.1.status=enabled", "macacl.1.acl.1.mac=00:00:5e:00:53:01",
				"macacl.1.acl.1.type=lock2ap",
			})
			assert_eq(s.macfilter, "deny", "a locked client is denied on this AP")
			assert_eq(#s.maclist, 1, "just the one client")
			assert_eq(s.maclist[1], "00:00:5e:00:53:01", "the locked client")
			s = push({"macacl.status=disabled"})
			assert_nil(s.macfilter, "unlocked: no filter left behind")
			assert_nil(s.maclist, "and no list")
		end
	},
	{
		name = "inform packet: lock2ap entries are kept apart from the user's, and recorded in st.lock2ap",
		fn = function()
			local provision = require("openwrt.provision")
			local sys_cfg = table.concat({
				"aaa.1.ssid=open-a", "aaa.1.wpa=2",
				"wireless.1.ssid=open-a", "wireless.1.parent=radio0", "wireless.1.devname=ath0",
				"aaa.2.ssid=open-b", "aaa.2.wpa=2",
				"wireless.2.ssid=open-b", "wireless.2.parent=radio0", "wireless.2.devname=ath1",
				"macacl.status=enabled",
				"macacl.1.devname=ath0", "macacl.1.status=enabled",
				"macacl.1.acl.status=enabled", "macacl.1.acl.policy=deny",
				"macacl.1.acl.1.status=enabled", "macacl.1.acl.1.mac=00:00:5E:00:53:21",
				"macacl.1.acl.1.type=lock2ap",
				"macacl.1.acl.2.status=enabled", "macacl.1.acl.2.mac=00:00:5e:00:53:30",
				"macacl.1.acl.2.type=user",
				"macacl.2.devname=ath1", "macacl.2.status=enabled",
				"macacl.2.acl.status=enabled", "macacl.2.acl.policy=deny",
				"macacl.2.acl.1.status=enabled", "macacl.2.acl.1.mac=00:00:5e:00:53:22",
				"macacl.2.acl.1.type=lock2ap",
			}, "\n") .. "\n"
			local _, vt = inform._parse_wifi_system_cfg(sys_cfg)
			assert_eq(#vt[1].mac_filter_list, 2, "both entries enforced")
			assert_eq(table.concat(vt[1].mac_filter_lock2ap, " "), "00:00:5e:00:53:21",
				"only the lock2ap one is a lock, lowercase")
			local st = {}
			assert_true(provision.record_lock2ap(st, vt), "first push records")
			assert_eq(table.concat(st.lock2ap, " "), "00:00:5e:00:53:21 00:00:5e:00:53:22",
				"the union over the VAPs, sorted")
			assert_false(provision.record_lock2ap(st, vt), "the same push changes nothing")
			assert_true(provision.record_lock2ap(st, {}), "no locks left")
			assert_nil(st.lock2ap, "cleared, not an empty table")
		end
	},
	{
		name = "inform packet: macacl lock2ap entries are denied whatever the WLAN's policy",
		fn = function()
			-- The firmware keeps lock2ap entries on a separate deny list (U7LR
			-- 6.8.2 addmac_lock2ap), so they are refused in allow mode too.
			local function run(policy, entries)
				local lines = {
					"aaa.1.ssid=openuf-test", "aaa.1.wpa=2",
					"wireless.1.ssid=openuf-test", "wireless.1.parent=radio0",
					"wireless.1.devname=ath0",
					"macacl.status=enabled",
					"macacl.1.devname=ath0", "macacl.1.status=enabled",
					"macacl.1.acl.status=enabled", "macacl.1.acl.policy=" .. policy,
				}
				for k, en in ipairs(entries) do
					lines[#lines + 1] = ("macacl.1.acl.%d.mac=%s"):format(k, en[1])
					lines[#lines + 1] = ("macacl.1.acl.%d.status=enabled"):format(k)
					lines[#lines + 1] = ("macacl.1.acl.%d.type=%s"):format(k, en[2])
				end
				local _, vt = inform._parse_wifi_system_cfg(table.concat(lines, "\n") .. "\n")
				return vt[1].mac_filter_policy, table.concat(vt[1].mac_filter_list, " "),
					table.concat(vt[1].mac_filter_lock2ap, " ")
			end
			local A, B, C = "00:00:5e:00:53:01", "00:00:5e:00:53:02", "00:00:5e:00:53:03"
			-- No filter of its own: the controller's own form.
			local p, l = run("deny", {{A, "lock2ap"}})
			assert_eq(p, "deny", "lock-only block stays deny")
			assert_eq(l, A, "the locked client is denied")
			p, l = run("deny", {{B, "user"}, {A, "lock2ap"}})
			assert_eq(l, A .. " " .. B, "deny list = user + locked")
			-- The same MAC as user and lock2ap appears once.
			_, l = run("deny", {{A, "user"}, {A:upper(), "lock2ap"}})
			assert_eq(l, A, "no duplicate across types or case")
			-- Allow: a locked MAC leaves the accept list, a lock2ap entry never
			-- joins it, and both are still locks for the sibling exchange.
			local locks
			p, l, locks = run("allow", {{A, "user"}, {B, "user"}, {B:upper(), "lock2ap"}, {C, "lock2ap"}})
			assert_eq(p, "allow", "policy kept")
			assert_eq(l, A, "allow list = user minus locked, never plus")
			assert_eq(locks, B .. " " .. C, "locks kept apart, lowercase")
			-- An unknown type counts as user, as before.
			_, l = run("allow", {{A, "other"}})
			assert_eq(l, A, "unknown type is a user entry")
		end
	},
	{
		name = "inform packet: lockap.resync exempts the clients locked here, once a minute and on change",
		fn = function()
			local sib = require("openwrt.siblings")
			local lockap = inform._lockap
			local orig = {time = lockap._time, read = lockap._read_file,
				u = inform._usteer, stderr = io.stderr}
			io.stderr = {write = function() end}
			local now = 50000
			lockap._time = function() return now end
			local store = {}
			local key = sib.derive_key("0123456789abcdef0123456789abcdef")
			local _, v5 = sib.build("00:00:5e:00:53:02", {{bssid = "00:00:5e:00:53:1c"}}, nil,
				{"00:00:5e:00:53:21", "00:00:5e:00:53:23"}, key, now)
			sib.record(store, v5, "00:00:5e:00:53:01", now, key)
			local text = cjson.encode(store)
			lockap._read_file = function(path) return path == sib.FILE and text or nil end
			local calls = {}
			inform._usteer = {set_locked = function(m) calls[#calls + 1] = table.concat(m, " ") end}
			lockap.reset()
			local st = {lock2ap = {"00:00:5e:00:53:23"}}
			local first = lockap.resync(st.lock2ap, inform._usteer)
			local held = lockap.is_locked("00:00:5e:00:53:21")
			now = now + 10
			local soon = lockap.resync(st.lock2ap, inform._usteer)
			now = now + 60
			local same = lockap.resync(st.lock2ap, inform._usteer)
			lockap._time, lockap._read_file, inform._usteer, io.stderr =
				orig.time, orig.read, orig.u, orig.stderr
			lockap.reset()
			assert_true(first, "rebuilt")
			assert_eq(calls[1], "00:00:5e:00:53:21", "usteer told the client locked here, not :23")
			assert_true(held, "and Roaming Assistant's set")
			assert_false(soon, "rate-limited")
			assert_false(same, "unchanged: usteer left alone")
			assert_eq(#calls, 1, "one call")
		end
	},
	{
		name = "inform packet: _parse_wifi_system_cfg maps WPA-PSK akm to wpa2",
		fn = function()
			local sys_cfg = "aaa.1.ssid=openuf-test\naaa.1.wpa=2\naaa.1.wpa.key.1.mgmt=WPA-PSK\n"
				.. "wireless.1.ssid=openuf-test\nwireless.1.parent=radio0\n"
			local _, vap_table = inform._parse_wifi_system_cfg(sys_cfg)
			assert_eq(vap_table[1].security, "wpa2", "WPA-PSK only -> wpa2")
		end
	},
	{
		name = "inform packet: _parse_wifi_system_cfg maps WPA-PSK+SAE akm to wpa2/wpa3 (mixed)",
		fn = function()
			-- transition mode, space-joined on a single key
			local sys_cfg = "aaa.1.ssid=openuf-test\naaa.1.wpa=2\naaa.1.wpa.key.1.mgmt=WPA-PSK SAE\n"
				.. "wireless.1.ssid=openuf-test\nwireless.1.parent=radio0\n"
			local _, vap_table = inform._parse_wifi_system_cfg(sys_cfg)
			assert_eq(vap_table[1].security, "wpa2/wpa3", "WPA-PSK+SAE -> mixed")
		end
	},
	{
		name = "inform packet: _parse_wifi_system_cfg maps split WPA-PSK/SAE keys to wpa2/wpa3",
		fn = function()
			-- transition mode, listed across separate wpa.key.<k>.mgmt entries
			local sys_cfg = "aaa.1.ssid=openuf-test\naaa.1.wpa=2\n"
				.. "aaa.1.wpa.key.1.mgmt=WPA-PSK\naaa.1.wpa.key.2.mgmt=SAE\n"
				.. "wireless.1.ssid=openuf-test\nwireless.1.parent=radio0\n"
			local _, vap_table = inform._parse_wifi_system_cfg(sys_cfg)
			assert_eq(vap_table[1].security, "wpa2/wpa3", "split PSK/SAE keys -> mixed")
		end
	},
	{
		name = "inform packet: _parse_wifi_system_cfg maps SAE-only akm to wpa3",
		fn = function()
			local sys_cfg = "aaa.1.ssid=openuf-test\naaa.1.wpa=2\naaa.1.wpa.key.1.mgmt=SAE\n"
				.. "wireless.1.ssid=openuf-test\nwireless.1.parent=radio0\n"
			local _, vap_table = inform._parse_wifi_system_cfg(sys_cfg)
			assert_eq(vap_table[1].security, "wpa3", "SAE only -> wpa3")
		end
	},
	{
		name = "inform packet: wpa3.transition makes a SAE-only akm mixed, not WPA3-only",
		fn = function()
			-- The exact bytes a real 10.4.57 gateway sends for a WPA2/WPA3
			-- transition WLAN: SAE is the ONLY akm -- no WPA-PSK beside it --
			-- and the transition is marked by its own key. Read the akm alone
			-- and this provisions as pure WPA3, dropping every WPA2-only
			-- client on the network.
			local sys_cfg = "aaa.1.ssid=openuf-test\naaa.1.wpa=2\n"
				.. "aaa.1.wpa.key.1.mgmt=SAE\naaa.1.wpa.psk=hunter22\n"
				.. "aaa.1.wpa3.support=enabled\naaa.1.wpa3.transition=enabled\n"
				.. "aaa.1.sae.anti_clogging=5\naaa.1.sae.sync=5\n"
				.. "aaa.1.wpa.1.pairwise=GCMP-256\n"
				.. "wireless.1.ssid=openuf-test\nwireless.1.parent=radio0\n"
			local _, vap_table = inform._parse_wifi_system_cfg(sys_cfg)
			assert_eq(vap_table[1].security, "wpa2/wpa3",
				"transition -> mixed, so WPA2 clients keep working")
			assert_eq(vap_table[1].sae_anti_clogging, 5, "SAE anti-clogging parsed")
			assert_eq(vap_table[1].sae_sync, 5, "SAE sync parsed")
			assert_eq(vap_table[1].pairwise, "GCMP-256", "pairwise cipher parsed")
		end
	},
	{
		name = "inform packet: aaa.<n>.wpa3.ft.status is parsed as its own tri-state",
		fn = function()
			-- A separate toggle from ft.status: the SAE emitter
			-- (com.ubnt.service.config.ubntconf.OXMua) writes it on every
			-- SAE push from isWpa3SaeFastRoamingEnabled(). "disabled" must
			-- survive as false, not collapse to nil -- nil means "the
			-- controller said nothing", which is a different instruction.
			local base = "aaa.1.ssid=openuf-test\naaa.1.wpa=2\n"
				.. "aaa.1.wpa.key.1.mgmt=SAE\naaa.1.wpa3.support=enabled\n"
				.. "aaa.1.wpa3.transition=enabled\naaa.1.ft.status=enabled\n"
			local tail = "wireless.1.ssid=openuf-test\nwireless.1.parent=radio0\n"

			local _, vt = inform._parse_wifi_system_cfg(
				base .. "aaa.1.wpa3.ft.status=enabled\n" .. tail)
			assert_eq(vt[1].wpa3_fast_roaming_enabled, true, "enabled -> true")

			local _, vt2 = inform._parse_wifi_system_cfg(
				base .. "aaa.1.wpa3.ft.status=disabled\n" .. tail)
			assert_eq(vt2[1].wpa3_fast_roaming_enabled, false,
				"disabled -> false, NOT nil (an and/or idiom would lose this)")

			local _, vt3 = inform._parse_wifi_system_cfg(base .. tail)
			assert_eq(vt3[1].wpa3_fast_roaming_enabled, nil,
				"absent -> nil, so non-SAE pushes are untouched")
			assert_eq(vt3[1].fast_roaming_enabled, true,
				"the WLAN-level ft.status is read independently")
		end
	},
	{
		-- Replay of a real 10.4.57 push (lab, 2026-09-27) for a WPA3-only
		-- WLAN with Fast Roaming on, once radio_caps2 claims bit 0x2. Before
		-- the bit, the same WLAN arrived with ft.status=disabled and
		-- wpa3.ft.status=disabled, so no 802.11r reached hostapd at all.
		name = "inform packet: captured WPA3-only + FT push reaches UCI as sae + ieee80211r",
		fn = function()
			local function run(ft)
				local ucihelper, db = new_apply_env()
				local sys_cfg = table.concat({
					"aaa.1.bss_transition=enabled", "aaa.1.devname=ath0",
					"aaa.1.ft.status=" .. ft, "aaa.1.id=6ab8c7ecc18fc00c5f8f66ed",
					"aaa.1.iapp_key=00112233445566778899AABBCCDDEEFF",
					"aaa.1.pmf.cipher=AES-128-CMAC", "aaa.1.pmf.mode=2",
					"aaa.1.pmf.status=enabled",
					"aaa.1.sae.psk.1.mac=ff:ff:ff:ff:ff:ff",
					"aaa.1.sae.psk.1.psk=openufopenuf",
					"aaa.1.ssid=ouf-w3only", "aaa.1.status=enabled",
					"aaa.1.wpa.1.pairwise=CCMP", "aaa.1.wpa.key.1.mgmt=SAE",
					"aaa.1.wpa.psk=openufopenuf",
					"aaa.1.wpa3.ft.status=" .. ft, "aaa.1.wpa3.support=enabled",
					"aaa.1.wpa3.transition=disabled", "aaa.1.wpa=2",
					"wireless.1.devname=ath0", "wireless.1.parent=radio0",
					"wireless.1.ssid=ouf-w3only", "wireless.1.status=enabled",
					"wireless.1.usage=user",
					"radio.1.phyname=radio0",
				}, "\n") .. "\n"
				local rt, vt = inform._parse_wifi_system_cfg(sys_cfg)
				ucihelper.apply_config({radio_table = rt, vap_table = vt}, nil)
				local section = "openuf_radio0_ouf_w3only_"
					.. ucihelper.derive_mobility_domain("ouf-w3only")
				return db.wireless and db.wireless[section], ucihelper
			end

			local s, ucihelper = run("enabled")
			assert_true(s ~= nil, "vap section created")
			-- This fork writes the pushed cipher explicitly (encryption_for).
			assert_eq(s.encryption, "sae+ccmp", "WPA3-only -> sae, not sae-mixed")
			assert_eq(s.ieee80211w, "2", "pmf.mode=2 -> ieee80211w required")
			assert_eq(s.ieee80211r, "1", "ft.status/wpa3.ft.status enabled -> 802.11r")
			assert_eq(s.mobility_domain, ucihelper.derive_mobility_domain("ouf-w3only"),
				"mobility domain derived from the SSID")
			-- The controller's iapp_key keys the wildcard key holders, and
			-- the firmware's PMK-R1 push and reassociation deadline apply.
			local r0 = type(s.r0kh) == "table" and s.r0kh[1] or s.r0kh
			local r1 = type(s.r1kh) == "table" and s.r1kh[1] or s.r1kh
			assert_eq(r0, "ff:ff:ff:ff:ff:ff,*,00112233445566778899aabbccddeeff", "r0kh: the controller's key")
			assert_eq(r1, "00:00:00:00:00:00,00:00:00:00:00:00,00112233445566778899aabbccddeeff",
				"r1kh: the controller's key")
			assert_eq(s.pmk_r1_push, "1", "PMK-R1 pushed, as UniFi firmware's template")
			assert_eq(s.reassociation_deadline, "3000", "3000 TU deadline")

			local s2 = run("disabled")
			assert_true(s2 ~= nil, "vap section created")
			assert_true(s2.ieee80211r ~= "1",
				"the pre-0x2 push (both FT keys disabled) leaves 802.11r off")
			assert_nil(s2.r0kh, "no 802.11r, no key holders")
		end
	},
	{
		name = "inform packet: wpa3.support without transition is WPA3-only",
		fn = function()
			local sys_cfg = "aaa.1.ssid=openuf-test\naaa.1.wpa=2\n"
				.. "aaa.1.wpa.key.1.mgmt=SAE\n"
				.. "aaa.1.wpa3.support=enabled\naaa.1.wpa3.transition=disabled\n"
				.. "wireless.1.ssid=openuf-test\nwireless.1.parent=radio0\n"
			local _, vap_table = inform._parse_wifi_system_cfg(sys_cfg)
			assert_eq(vap_table[1].security, "wpa3", "support without transition -> WPA3 only")
		end
	},
	{
		name = "inform packet: an Enhanced Open WLAN parses as owe",
		fn = function()
			-- Captured on 10.4.57 with radio_caps2 0xB (2026-09-27), trimmed.
			-- The akm is the only marker: no aaa.<n>.wpa, psk or pmf keys.
			local sys_cfg = "aaa.5.devname=ath4\naaa.5.ssid=ouf-owe\naaa.5.hide_ssid=false\n"
				.. "aaa.5.ft.status=disabled\naaa.5.id=6ab8d43fc18fc00c5f8f6756\n"
				.. "aaa.5.wpa.key.1.mgmt=OWE\n"
				.. "wireless.5.devname=ath4\nwireless.5.ssid=ouf-owe\n"
				.. "wireless.5.parent=radio0\nwireless.5.authmode=0\nwireless.5.hide_ssid=false\n"
			local _, vap_table = inform._parse_wifi_system_cfg(sys_cfg)
			assert_eq(#vap_table, 1, "one vap")
			assert_eq(vap_table[1].security, "owe", "OWE akm -> owe, not open")
			assert_nil(vap_table[1].owe_transition, "no transition without a partner")
		end
	},
	{
		name = "inform packet: an OWE transition pair collapses into one owe_transition vap",
		fn = function()
			-- Captured on 10.4.57 (2026-09-27), trimmed to one radio: the open
			-- half and the hidden OWE half share the SSID and name each other
			-- in owe_devname. OpenWrt builds both BSSes from one section, and
			-- two sections on one radio with one SSID would collapse anyway.
			local sys_cfg = "aaa.5.devname=ath4\naaa.5.ssid=ouf-owe\naaa.5.hide_ssid=false\n"
				.. "aaa.5.id=6ab8d43fc18fc00c5f8f6756\naaa.5.owe_devname=ath6\n"
				.. "wireless.5.devname=ath4\nwireless.5.ssid=ouf-owe\n"
				.. "wireless.5.parent=radio0\nwireless.5.authmode=0\nwireless.5.hide_ssid=false\n"
				.. "aaa.7.devname=ath6\naaa.7.ssid=ouf-owe\naaa.7.hide_ssid=true\n"
				.. "aaa.7.id=6ab8d43fc18fc00c5f8f6756\naaa.7.owe_devname=ath4\n"
				.. "aaa.7.wpa.key.1.mgmt=OWE\n"
				.. "wireless.7.devname=ath6\nwireless.7.ssid=ouf-owe\n"
				.. "wireless.7.parent=radio0\nwireless.7.authmode=0\nwireless.7.hide_ssid=true\n"
			local _, vap_table = inform._parse_wifi_system_cfg(sys_cfg)
			assert_eq(#vap_table, 1, "the hidden OWE half is not a vap of its own")
			local v = vap_table[1]
			assert_eq(v.security, "owe", "the open half carries the WLAN as owe")
			assert_true(v.owe_transition, "marked for owe_transition")
			assert_false(v.hide_ssid, "the visible half's hide_ssid, not the hidden one's")
			assert_eq(v.wlanconf_id, "6ab8d43fc18fc00c5f8f6756", "id kept")
		end
	},
	{
		name = "inform packet: owe_devname pointing at a non-OWE vap is not a transition",
		fn = function()
			-- Only a partner that really is OWE makes a pair. Anything else
			-- stays as the wire says, rather than silently dropping a WLAN.
			local sys_cfg = "aaa.1.devname=ath0\naaa.1.ssid=a\naaa.1.owe_devname=ath1\n"
				.. "wireless.1.ssid=a\nwireless.1.parent=radio0\n"
				.. "aaa.2.devname=ath1\naaa.2.ssid=b\n"
				.. "wireless.2.ssid=b\nwireless.2.parent=radio0\n"
			local _, vap_table = inform._parse_wifi_system_cfg(sys_cfg)
			assert_eq(#vap_table, 2, "both kept")
			assert_eq(vap_table[1].security, "open", "still open")
			assert_nil(vap_table[1].owe_transition, "no transition")
		end
	},
	{
		-- The consumer side of the pair above, on both radios, as the lab's
		-- UCI mock recorded it: one section per radio, encryption=owe,
		-- owe_transition=1, visible, no key.
		name = "inform packet: a captured OWE transition push reaches UCI as one owe_transition section per radio",
		fn = function()
			local ucihelper, db = new_apply_env()
			local lines = {}
			-- radio0: ath4 open + ath6 hidden; radio1: ath5 open + ath7 hidden.
			for _, p in ipairs({{5, "ath4", "ath6", "radio0", false}, {7, "ath6", "ath4", "radio0", true},
					{6, "ath5", "ath7", "radio1", false}, {8, "ath7", "ath5", "radio1", true}}) do
				local n, dev, peer, parent, hidden = p[1], p[2], p[3], p[4], p[5]
				local pre = "aaa." .. n .. "."
				lines[#lines + 1] = pre .. "devname=" .. dev
				lines[#lines + 1] = pre .. "owe_devname=" .. peer
				lines[#lines + 1] = pre .. "ssid=ouf-owe"
				lines[#lines + 1] = pre .. "id=6ab8d43fc18fc00c5f8f6756"
				lines[#lines + 1] = pre .. "hide_ssid=" .. tostring(hidden)
				lines[#lines + 1] = pre .. "pmf.status=enabled"
				lines[#lines + 1] = pre .. "pmf.mode=1"
				if hidden then lines[#lines + 1] = pre .. "wpa.key.1.mgmt=OWE" end
				local wpre = "wireless." .. n .. "."
				lines[#lines + 1] = wpre .. "devname=" .. dev
				lines[#lines + 1] = wpre .. "ssid=ouf-owe"
				lines[#lines + 1] = wpre .. "parent=" .. parent
				lines[#lines + 1] = wpre .. "authmode=0"
				lines[#lines + 1] = wpre .. "hide_ssid=" .. tostring(hidden)
			end
			lines[#lines + 1] = "radio.1.phyname=radio0"
			lines[#lines + 1] = "radio.2.phyname=radio1"
			local rt, vt = inform._parse_wifi_system_cfg(table.concat(lines, "\n") .. "\n")
			assert_eq(#vt, 2, "one vap per radio: the hidden halves are folded in")
			ucihelper.apply_config({radio_table = rt, vap_table = vt}, nil)
			local suffix = "_ouf_owe_" .. ucihelper.derive_mobility_domain("ouf-owe")
			for _, radio in ipairs({"radio0", "radio1"}) do
				local s = db.wireless["openuf_" .. radio .. suffix]
				assert_true(s ~= nil, radio .. ": section created")
				assert_eq(s.encryption, "owe", radio .. ": bare owe, so the generator pairs it")
				assert_eq(s.owe_transition, "1", radio .. ": transition mode")
				assert_eq(s.hidden, "0", radio .. ": the open BSS stays visible")
				assert_nil(s.key, radio .. ": no key")
				assert_eq(s.openuf_wlanconf_id, "6ab8d43fc18fc00c5f8f6756", radio .. ": id kept")
			end
		end
	},
	{
		name = "inform packet: private pre-shared keys parse into vap.ppsk in wire order",
		fn = function()
			-- Captured on 10.4.57 with wifi_caps 0x10002C (2026-09-27, upstream),
			-- trimmed: a key on a VLAN-1 network has no vlanid, and the WLAN's
			-- own wpa.psk is a random passphrase the controller generated.
			local sys_cfg = "aaa.1.devname=ath0\naaa.1.ssid=ouf-ppsk\naaa.1.wpa=2\n"
				.. "aaa.1.id=6ab8f2ae1819ec65363e3257\naaa.1.wpa.key.1.mgmt=WPA-PSK\n"
				.. "aaa.1.wpa.psk=A[fGy>a~#h^o2_50ZcGbfGnb2.Y\"*W9Z\naaa.1.dynamic_vlan=1\n"
				.. "aaa.1.wpa.psk_file.status=enabled\n"
				.. "aaa.1.wpa.psk_file.1.psk=keydefault1\n"
				.. "aaa.1.wpa.psk_file.2.psk=keyvlan20a\naaa.1.wpa.psk_file.2.vlanid=20\n"
				.. "aaa.1.wpa.psk_file.3.psk=keyvlan30a\naaa.1.wpa.psk_file.3.vlanid=30\n"
				.. "aaa.1.wpa.1.pairwise=CCMP\naaa.1.br.devname=br0\n"
				.. "wireless.1.devname=ath0\nwireless.1.ssid=ouf-ppsk\nwireless.1.parent=radio0\n"
			local _, vap_table = inform._parse_wifi_system_cfg(sys_cfg)
			assert_eq(#vap_table, 1, "one vap")
			local v = vap_table[1]
			assert_eq(v.security, "wpa2", "still a WPA2 WLAN")
			assert_eq(v.x_passphrase, 'A[fGy>a~#h^o2_50ZcGbfGnb2.Y"*W9Z', "its own key kept")
			assert_false(v.vlan_enabled, "the WLAN itself is untagged")
			assert_eq(#v.ppsk, 3, "three keys")
			assert_eq(v.ppsk[1].key, "keydefault1", "wire order")
			assert_nil(v.ppsk[1].vid, "no vlanid: the VAP's own network")
			assert_eq(v.ppsk[2].vid, 20, "numeric VLAN")
			assert_eq(v.ppsk[3].key, "keyvlan30a", "third key")
			assert_eq(v.ppsk[3].vid, 30, "third VLAN")
		end
	},
	{
		name = "inform packet: a WLAN whose keys come from RADIUS only is skipped, optional kept",
		fn = function()
			-- UID IoT: aaa.<n>.wpa.psk_radius (0/1/2, hostapd's own values).
			-- The push carries a RADIUS server for it only with RADIUS MAC
			-- authentication on (hostapd asks for the key in that request).
			local function parse(mode, extra)
				local sys_cfg = "aaa.1.ssid=iot\naaa.1.wpa=2\naaa.1.wpa.key.1.mgmt=WPA-PSK\n"
					.. "aaa.1.wpa.psk=basepass123\naaa.1.wpa.psk_radius=" .. mode .. "\n"
					.. (extra or "")
					.. "wireless.1.ssid=iot\nwireless.1.parent=radio0\n"
				local real = io.stderr
				io.stderr = {write = function() end}
				local _, vt = inform._parse_wifi_system_cfg(sys_cfg)
				io.stderr = real
				return vt
			end
			assert_eq(#parse("2"), 0, "required: nobody could join it")
			assert_eq(#parse("1"), 1, "optional: the local key still works")
			assert_eq(#parse("0"), 1, "disabled: an ordinary WLAN")
			local vt = parse("2", "aaa.1.radius.auth.1.ip=192.0.2.10\naaa.1.radius.auth.1.port=1812\n"
				.. "aaa.1.radius.auth.1.secret=s3cr3t\naaa.1.radius.macacl.status=enabled\n"
				.. "aaa.1.radius.macacl.format=%.2x%.2x%.2x%.2x%.2x%.2x\n")
			assert_eq(#vt, 1, "required, with MAC authentication's server: provisioned")
			assert_true(vt[1].radius_psk, "as OpenWrt's ppsk")
			local ucihelper, db = new_apply_env()
			ucihelper._bcfilter = {reconcile = function() end}
			ucihelper._shaper   = {reconcile = function() end}
			ucihelper.apply_config({radio_table = {}, vap_table = vt}, nil)
			assert_eq(db.wireless.openuf_radio0_iot.ppsk, "1", "ppsk=1: wpa_psk_radius=2")
			assert_eq(db.wireless.openuf_radio0_iot.auth_server[1], "192.0.2.10", "asking this server")
		end
	},
	{
		name = "inform packet: invalid private pre-shared keys are dropped, the rest kept",
		fn = function()
			local function parse(extra, head)
				local sys_cfg = (head or "aaa.1.wpa=2\naaa.1.wpa.key.1.mgmt=WPA-PSK\n")
					.. "aaa.1.ssid=k\naaa.1.wpa.psk=basepass123\n" .. extra
					.. "wireless.1.ssid=k\nwireless.1.parent=radio0\n"
				local real = io.stderr
				io.stderr = {write = function() end}
				local _, vt = inform._parse_wifi_system_cfg(sys_cfg)
				io.stderr = real
				return vt[1]
			end
			local on = "aaa.1.wpa.psk_file.status=enabled\n"
			local v = parse(on .. "aaa.1.wpa.psk_file.1.psk=short\n"
				.. "aaa.1.wpa.psk_file.2.psk=goodkey12\naaa.1.wpa.psk_file.2.vlanid=0\n"
				.. "aaa.1.wpa.psk_file.3.psk=goodkey34\naaa.1.wpa.psk_file.3.vlanid=4095\n"
				.. "aaa.1.wpa.psk_file.4.psk=goodkey56\naaa.1.wpa.psk_file.4.vlanid=abc\n"
				.. "aaa.1.wpa.psk_file.5.psk=" .. string.rep("a", 64) .. "\n"
				.. "aaa.1.wpa.psk_file.6.psk=" .. string.rep("z", 64) .. "\n"
				.. "aaa.1.wpa.psk_file.7.psk=tab\tinside\n"
				.. "aaa.1.wpa.psk_file.10.psk=goodkey78\naaa.1.wpa.psk_file.10.vlanid=4094\n")
			assert_eq(#v.ppsk, 2, "only the two valid keys survive")
			assert_eq(v.ppsk[1].key, string.rep("a", 64), "64 hex digits is a raw PSK")
			assert_eq(v.ppsk[2].vid, 4094, "index 10 sorts after 5, numerically")
			assert_nil(parse("aaa.1.wpa.psk_file.status=disabled\n"
				.. "aaa.1.wpa.psk_file.1.psk=goodkey12\n").ppsk, "status off: no keys")
			assert_nil(parse("aaa.1.wpa.psk_file.1.psk=goodkey12\n").ppsk,
				"no status: no keys")
			assert_nil(parse(on .. "aaa.1.wpa.psk_file.1.psk=goodkey12\n", "").ppsk,
				"an open WLAN has no keys to add")
			assert_nil(parse(on .. "aaa.1.wpa.psk_file.1.psk=goodkey12\n",
				"aaa.1.wpa.key.1.mgmt=OWE\n").ppsk,
				"nor has an Enhanced Open one: OWE has no passphrase to vary")
			assert_eq(#parse(on .. "aaa.1.wpa.psk_file.1.psk=goodkey12\n",
				"aaa.1.wpa=2\naaa.1.wpa.key.1.mgmt=SAE\n").ppsk, 1, "an SAE WLAN has them too")
		end
	},
	{
		name = "inform packet: _parse_wifi_system_cfg reads the per-station SAE keys (sae.psk.<n>)",
		fn = function()
			local base = "aaa.1.ssid=sae-keys\naaa.1.wpa=2\naaa.1.wpa.key.1.mgmt=SAE\n"
				.. "wireless.1.ssid=sae-keys\nwireless.1.parent=radio0\n"
			local real = io.stderr
			io.stderr = {write = function() end}
			local _, v = inform._parse_wifi_system_cfg(base
				.. "aaa.1.sae.psk.1.psk=mainpass123\naaa.1.sae.psk.1.mac=ff:ff:ff:ff:ff:ff\n"
				.. "aaa.1.sae.psk.2.psk=stationkey1\naaa.1.sae.psk.2.mac=00:00:5E:00:53:01\n"
				.. "aaa.1.sae.psk.2.vlan=30\naaa.1.sae.psk.2.id=phone\n"
				.. "aaa.1.sae.psk.3.psk=anystation1\n"
				.. "aaa.1.sae.psk.4.psk=short\n"
				.. "aaa.1.sae.psk.5.psk=badvlankey1\naaa.1.sae.psk.5.vlan=9999\n"
				.. "aaa.1.sae.psk.6.psk=badmackey11\naaa.1.sae.psk.6.mac=zz\n"
				.. "aaa.1.sae.psk.7.psk=tab\tinside1\n")
			local p = v[1].ppsk
			assert_eq(#p, 2, "own key (ff:..), short, bad VLAN, bad MAC and non-printable are left out")
			assert_eq(p[1].key, "stationkey1", "key 2")
			assert_eq(p[1].vid, 30, "its VLAN")
			assert_eq(p[1].mac, "00:00:5e:00:53:01", "its station, lowercased")
			assert_eq(p[2].key, "anystation1", "key 3")
			assert_nil(p[2].mac, "no mac: any station")
			local _, d = inform._parse_wifi_system_cfg(base
				.. "aaa.1.wpa.psk_file.status=enabled\naaa.1.wpa.psk_file.1.psk=anystation1\n"
				.. "aaa.1.sae.psk.2.psk=anystation1\n")
			assert_eq(#d[1].ppsk, 1, "psk_file + sae.psk duplicates collapse")
			local _, none = inform._parse_wifi_system_cfg(base)
			assert_nil(none[1].ppsk, "no keys -> nil")
			local _, wpa2 = inform._parse_wifi_system_cfg(
				"aaa.1.ssid=k\naaa.1.wpa=2\naaa.1.wpa.key.1.mgmt=WPA-PSK\n"
				.. "wireless.1.ssid=k\nwireless.1.parent=radio0\n"
				.. "aaa.1.sae.psk.1.psk=anystation1\n")
			assert_nil(wpa2[1].ppsk, "a WPA2-only WLAN has no SAE keys")
			io.stderr = real
		end
	},
	{
		name = "inform packet: a captured PPSK push reaches UCI as stations and VLANs",
		fn = function()
			-- The consumer side, end to end: the captured keys through the
			-- parser and apply_config into a recording mock cursor.
			local ucihelper, db = new_apply_env()
			ucihelper._uci.cursor():set("network", "br_lan", "device")
			local _, vt = inform._parse_wifi_system_cfg(
				"aaa.1.ssid=ouf-ppsk\naaa.1.wpa=2\naaa.1.wpa.key.1.mgmt=WPA-PSK\n"
				.. "aaa.1.wpa.psk=basepass123\naaa.1.dynamic_vlan=1\n"
				.. "aaa.1.wpa.psk_file.status=enabled\n"
				.. "aaa.1.wpa.psk_file.1.psk=keydefault1\n"
				.. "aaa.1.wpa.psk_file.2.psk=keyvlan20a\naaa.1.wpa.psk_file.2.vlanid=20\n"
				.. "aaa.1.br.devname=br0\n"
				.. "wireless.1.ssid=ouf-ppsk\nwireless.1.parent=radio0\n")
			ucihelper.apply_config({radio_table = {}, vap_table = vt},
				{net = {lan_cpueth = "eth1"}})
			local iface = "openuf_radio0_ouf_ppsk_" .. ucihelper.derive_mobility_domain("ouf-ppsk")
			local w = db.wireless
			assert_not_nil(w[iface], "the VAP, under its sanitised name")
			assert_eq(w[iface].dynamic_vlan, "1", "dynamic_vlan on the VAP")
			assert_eq(w[iface].key, "basepass123", "the WLAN's own key")
			assert_eq(w[iface .. "_psk1"].key, "keydefault1", "the untagged key")
			assert_nil(w[iface .. "_psk1"].vid, "on the VAP's network")
			assert_eq(w[iface .. "_psk2"].vid, "20", "the VLAN key")
			assert_eq(w[iface .. "_vlan20"].network[1], "openuf_vlan20", "its VLAN's L2")
			assert_not_nil(db.network.openuf_vlan20, "which exists")
		end
	},
	{
		name = "inform packet: _parse_wifi_system_cfg wpa=2 without any key.mgmt stays wpa2",
		fn = function()
			local sys_cfg = "aaa.1.ssid=openuf-test\naaa.1.wpa=2\n"
				.. "wireless.1.ssid=openuf-test\nwireless.1.parent=radio0\n"
			local _, vap_table = inform._parse_wifi_system_cfg(sys_cfg)
			assert_eq(vap_table[1].security, "wpa2", "wpa=2, no akm -> wpa2 (unchanged)")
		end
	},
	{
		name = "inform packet: a WLAN with no akm is OWE, WEP (skipped) or open, in the firmware's order",
		fn = function()
			local logged = {}
			local function parse(extra)
				local sys_cfg = "aaa.1.ssid=s\n" .. extra
					.. "wireless.1.ssid=s\nwireless.1.parent=radio0\n"
				local real = io.stderr
				io.stderr = {write = function(_, m) logged[#logged + 1] = m end}
				local _, vt = inform._parse_wifi_system_cfg(sys_cfg)
				io.stderr = real
				return vt
			end
			local on, off = "aaa.1.wpa3.support=enabled\n", "aaa.1.wpa3.transition=disabled\n"
			local vt = parse(on .. off)
			assert_eq(#vt, 1, "wpa3.support + transition off: built")
			assert_eq(vt[1].security, "owe", "... as an OWE-only BSS")
			assert_nil(vt[1].owe_transition, "not a transition pair")
			assert_eq(parse(on)[1].security, "open",
				"an absent wpa3.transition counts as on: open, as the firmware does")
			assert_eq(parse(on .. "aaa.1.wpa3.transition=enabled\n")[1].security, "open",
				"transition on: open")
			assert_eq(parse(on .. off .. "aaa.1.security=wep128\n")[1].security, "owe",
				"OWE-only is decided before WEP")
			logged = {}
			assert_eq(#parse("aaa.1.security=wep128\n"), 0, "WEP: skipped, never built open")
			assert_eq(#parse("aaa.1.security=wep64\n"), 0, "wep64 too")
			assert_eq(#logged, 2, "each WEP skip is logged")
			assert_eq(parse("aaa.1.security=open\n")[1].security, "open", "security=open: open")
			assert_eq(parse("aaa.1.security=bogus\n")[1].security, "open",
				"an unknown security value stays open, as the firmware does")
			assert_eq(parse("")[1].security, "open", "no security key at all: open")
			local sae = parse("aaa.1.wpa=2\naaa.1.wpa.key.1.mgmt=SAE\naaa.1.security=wep128\n" .. on .. off)
			assert_eq(#sae, 1, "a key management overrides a stray WEP value")
			assert_eq(sae[1].security, "wpa3", "... and builds the WPA path")
		end
	},
	{
		name = "inform packet: _parse_wifi_system_cfg parses wireless.<n>.no2ghz_oui (Band Steering)",
		fn = function()
			local sys_cfg = "aaa.1.ssid=openuf-test\naaa.1.wpa=2\n"
				.. "wireless.1.ssid=openuf-test\nwireless.1.parent=radio0\nwireless.1.no2ghz_oui=enabled\n"
			local _, vap_table = inform._parse_wifi_system_cfg(sys_cfg)
			assert_eq(vap_table[1].no2ghz_oui, true, "no2ghz_oui=enabled -> true")
		end
	},
	{
		name = "inform packet: _parse_wifi_system_cfg parses wireless.<n>.no2ghz_oui=disabled as false",
		fn = function()
			local sys_cfg = "aaa.1.ssid=openuf-test\naaa.1.wpa=2\n"
				.. "wireless.1.ssid=openuf-test\nwireless.1.parent=radio0\nwireless.1.no2ghz_oui=disabled\n"
			local _, vap_table = inform._parse_wifi_system_cfg(sys_cfg)
			assert_eq(vap_table[1].no2ghz_oui, false, "no2ghz_oui=disabled -> false")
		end
	},
	{
		name = "inform packet: _parse_wifi_system_cfg leaves no2ghz_oui nil when absent",
		fn = function()
			local sys_cfg = "aaa.1.ssid=openuf-test\naaa.1.wpa=2\n"
				.. "wireless.1.ssid=openuf-test\nwireless.1.parent=radio0\n"
			local _, vap_table = inform._parse_wifi_system_cfg(sys_cfg)
			assert_eq(vap_table[1].no2ghz_oui, nil, "no no2ghz_oui key -> nil")
		end
	},
	{
		name = "inform packet: _parse_wifi_system_cfg parses wireless.<n>.advertise_ap_name (Show AP Name in Beacon)",
		fn = function()
			local sys_cfg = "aaa.1.ssid=openuf-test\naaa.1.wpa=2\n"
				.. "wireless.1.ssid=openuf-test\nwireless.1.parent=radio0\nwireless.1.advertise_ap_name=enabled\n"
			local _, vap_table = inform._parse_wifi_system_cfg(sys_cfg)
			assert_eq(vap_table[1].advertise_ap_name, true, "advertise_ap_name=enabled -> true")
		end
	},
	{
		name = "inform packet: _parse_wifi_system_cfg leaves advertise_ap_name nil when absent",
		fn = function()
			local sys_cfg = "aaa.1.ssid=openuf-test\naaa.1.wpa=2\n"
				.. "wireless.1.ssid=openuf-test\nwireless.1.parent=radio0\n"
			local _, vap_table = inform._parse_wifi_system_cfg(sys_cfg)
			assert_eq(vap_table[1].advertise_ap_name, nil, "no advertise_ap_name key -> nil")
		end
	},
	{
		name = "inform packet: handle_response parses resolv.host.1.name and threads it as opts.device_name",
		fn = function()
			local st = sample_state()
			local applied_opts
			inform._ucihelper = {
				apply_config = function(_, _, opts) applied_opts = opts end,
			}
			local orig_usteer = inform._usteer.set_enabled
			inform._usteer.set_enabled = function() end
			local sys_cfg = "aaa.1.ssid=openuf-test\naaa.1.wpa=2\n"
				.. "wireless.1.ssid=openuf-test\nwireless.1.parent=radio0\n"
				.. "resolv.host.1.name=Living-Room-AP\n"
			local resp = ('{"_type":"setparam","system_cfg":"%s"}'):format(sys_cfg:gsub("\n", "\\n"))
			inform.handle_response(resp, st, {net = {lan_cpueth = "eth0"}})
			inform._ucihelper = nil
			inform._usteer.set_enabled = orig_usteer
			assert_eq(applied_opts.device_name, "Living-Room-AP", "resolv.host.1.name threaded through as opts.device_name")
		end
	},
	{
		name = "inform packet: handle_response beacons the identity MAC as opts.peer_ie",
		fn = function()
			-- The sibling-AP element carries the MAC the controller knows the
			-- device by, so another openUF AP's scan can tag this BSS
			-- is_unifi + serialno instead of reporting it as a rogue.
			local st = sample_state({mac = "00:00:5e:00:53:20"})
			local applied_opts
			inform._ucihelper = {
				apply_config = function(_, _, opts) applied_opts = opts end,
			}
			local orig_usteer = inform._usteer.set_enabled
			inform._usteer.set_enabled = function() end
			local sys_cfg = "aaa.1.ssid=openuf-test\naaa.1.wpa=2\n"
				.. "wireless.1.ssid=openuf-test\nwireless.1.parent=radio0\n"
			local resp = ('{"_type":"setparam","system_cfg":"%s"}'):format(sys_cfg:gsub("\n", "\\n"))
			inform.handle_response(resp, st, {net = {lan_cpueth = "eth0"}})
			inform._ucihelper = nil
			inform._usteer.set_enabled = orig_usteer
			assert_eq(applied_opts.peer_ie, "dd0d026f556f55460100005e005320",
				"the identity MAC, in the element sysinfo.peer_ie_hex builds")
		end
	},
	{
		name = "inform packet: handle_response setparam applies WiFi config from system_cfg via ucihelper",
		fn = function()
			local st = sample_state()
			local applied_resp, applied_cfg, applied_opts
			inform._ucihelper = {
				apply_config = function(resp, cfg, opts)
					applied_resp, applied_cfg, applied_opts = resp, cfg, opts
				end,
			}
			local orig_usteer = inform._usteer.set_enabled
			inform._usteer.set_enabled = function() end  -- avoid touching real UCI in this test
			local cfg = {net = {lan_cpueth = "eth0"}}
			local sys_cfg = "radio.1.phyname=radio0\nradio.1.channel=6\nradio.1.txpower=20\n"
				.. "aaa.1.ssid=openuf-test\naaa.1.wpa=2\naaa.1.wpa.psk=TestPass123\n"
				.. "wireless.1.ssid=openuf-test\nwireless.1.parent=radio0\n"
			local resp = ('{"_type":"setparam","system_cfg":"%s"}'):format(sys_cfg:gsub("\n", "\\n"))
			inform.handle_response(resp, st, cfg)
			inform._ucihelper = nil
			inform._usteer.set_enabled = orig_usteer
			assert_true(applied_resp ~= nil, "ucihelper.apply_config was called")
			assert_eq(#applied_resp.vap_table, 1, "one vap passed through")
			assert_eq(applied_resp.vap_table[1].ssid, "openuf-test", "ssid passed through")
			assert_eq(applied_cfg, cfg, "cfg passed through unchanged")
			assert_false(applied_opts.band_steering_active,
				"band_steering_active false -- no vap has no2ghz_oui enabled")
		end
	},
	{
		-- syswrapper.sh apply-config (U7LR 6.8.2): a failed fast apply falls
		-- back to ONE full provision. Without it a failed adoption push, which
		-- _settle_cfgversion never holds back, kept the old WLANs until the
		-- next controller change.
		name = "inform packet: a failed WiFi apply is retried once as a full provision",
		fn = function()
			local orig_usteer, orig_err = inform._usteer.set_enabled, io.stderr
			inform._usteer.set_enabled = function() end
			local logged = {}
			io.stderr = {write = function(_, s) logged[#logged + 1] = s end}
			local sys_cfg = "aaa.1.ssid=openuf-test\naaa.1.wpa=2\naaa.1.wpa.psk=TestPass123\n"
				.. "wireless.1.ssid=openuf-test\nwireless.1.parent=radio0\n"
			local resp = ('{"_type":"setparam","mgmt_cfg":"cfgversion=abc123\\n","system_cfg":"%s"}')
				:format(sys_cfg:gsub("\n", "\\n"))
			local function run(fail_times)
				local st, calls, inputs = sample_state({cfgversion = "old"}), 0, {}
				inform._ucihelper = {apply_config = function(r)
					calls = calls + 1
					inputs[calls] = r
					if calls <= fail_times then error("uci commit wireless failed") end
				end}
				logged = {}
				inform.handle_response(resp, st, {net = {lan_cpueth = "eth0"}})
				return st, calls, inputs
			end
			local ok, err = pcall(function()
				local st, calls, inputs = run(1)
				assert_eq(calls, 2, "one failure -> one full-provision retry")
				assert_eq(inputs[2].vap_table[1].ssid, "openuf-test", "the retry applies the same push")
				assert_eq(st.cfgversion_effective, "abc123", "the retry's success counts as applied")
				assert_contains(table.concat(logged), "full provision", "the fallback is logged")

				st, calls = run(5)
				assert_eq(calls, 2, "a second failure gives up: no loop")
				assert_eq(st.cfgversion_effective, nil, "never reported as applied")
				assert_contains(table.concat(logged), "failed too", "the give-up is logged")

				st, calls = run(0)
				assert_eq(calls, 1, "a clean apply runs once")
				assert_eq(st.cfgversion_effective, "abc123", "applied")
				assert_false(table.concat(logged):find("full provision", 1, true) ~= nil,
					"and logs no fallback")
			end)
			inform._ucihelper = nil
			inform._usteer.set_enabled, io.stderr = orig_usteer, orig_err
			if not ok then error(err, 0) end
		end
	},
	{
		name = "inform packet: handle_response setparam skips ucihelper.apply_config when system_cfg has no WiFi keys",
		fn = function()
			local st = sample_state()
			local called = false
			inform._ucihelper = {
				apply_config = function() called = true end,
			}
			local cfg = {net = {lan_cpueth = "eth0"}}
			local resp = '{"_type":"setparam","system_cfg":"netconf.1.ip=172.19.0.2\\ndhcpc.1.status=enabled\\n"}'
			inform.handle_response(resp, st, cfg)
			inform._ucihelper = nil
			assert_false(called, "apply_config not called without any aaa./wireless./radio. keys")
		end
	},
	{
		name = "inform packet: handle_response setdefault resets state",
		fn = function()
			local st = sample_state({
				authkey  = "aabbccddeeff00112233445566778899",
				adopted  = true,
				use_gcm  = true,
			})
			inform.handle_response('{"_type":"setdefault"}', st)
			assert_false(st.adopted,  "adopted reset to false")
			assert_false(st.use_gcm, "use_gcm reset to false")
			assert_eq(st.authkey, state.DEFAULT_KEY, "authkey reset to default")
		end
	},
	{
		name = "inform packet: handle_response setdefault preserves mac/ip/hostname",
		fn = function()
			-- mac/ip/hostname are populated once at M.run() startup and never
			-- persisted to state.json -- a factory reset must not wipe the
			-- device's live-detected identity mid-run.
			local st = sample_state({adopted = true})
			inform.handle_response('{"_type":"setdefault"}', st)
			assert_eq(st.mac,      "aa:bb:cc:dd:ee:ff", "mac preserved across reset")
			assert_eq(st.ip,       "192.168.1.100",     "ip preserved across reset")
			assert_eq(st.hostname, "testap",            "hostname preserved across reset")
		end
	},
	{
		name = "inform packet: handle_response setdefault unlocks bootstrap account when configured",
		fn = function()
			local st = sample_state({adopted = true})
			local calls = {}
			local orig = inform._run_cmd
			inform._run_cmd = function(cmd) calls[#calls + 1] = cmd; return "" end
			inform.handle_response('{"_type":"setdefault"}', st, {config = {bootstrap_adopt_user = "ubnt"}})
			inform._run_cmd = orig
			assert_eq(#calls, 1, "exactly one passwd command issued")
			assert_contains(calls[1], "passwd -u", "unlock command issued")
			assert_contains(calls[1], "ubnt", "unlock command targets ubnt")
		end
	},
	{
		name = "inform packet: handle_response setdefault does nothing when bootstrap account not configured",
		fn = function()
			local st = sample_state({adopted = true})
			local calls = {}
			local orig = inform._run_cmd
			inform._run_cmd = function(cmd) calls[#calls + 1] = cmd; return "" end
			inform.handle_response('{"_type":"setdefault"}', st, {config = {}})
			inform._run_cmd = orig
			assert_eq(#calls, 0, "no passwd command issued when bootstrap_adopt_user unset")
		end
	},
	{
		name = "inform packet: handle_response upgrade stores version/url only",
		fn = function()
			local st = sample_state()
			local resp = '{"_type":"upgrade","version":"6.6.99","url":"http://unifi/fw.bin"}'
			local result = inform.handle_response(resp, st)
			assert_eq(st.upgrade_requested_version, "6.6.99", "version stored")
			assert_eq(st.upgrade_requested_url, "http://unifi/fw.bin", "url stored")
			assert_false(result, "upgrade does not trigger a follow-up inform")
		end
	},
	{
		name = "inform packet: handle_response upgrade never flashes/reboots",
		fn = function()
			-- state.save() legitimately calls os.execute("mkdir -p ...") --
			-- what must NEVER happen is a sysupgrade/reboot/download command.
			local st = sample_state()
			local orig_execute = os.execute
			local commands = {}
			os.execute = function(cmd, ...)
				commands[#commands + 1] = cmd
				return orig_execute(cmd, ...)
			end
			local ok = pcall(inform.handle_response,
				'{"_type":"upgrade","version":"6.6.99","url":"http://unifi/fw.bin"}', st)
			os.execute = orig_execute
			assert_true(ok, "handle_response did not error")
			for _, cmd in ipairs(commands) do
				assert_true(type(cmd) == "string", "command is a string")
				assert_false(cmd:find("sysupgrade") ~= nil, "no sysupgrade: " .. cmd)
				assert_false(cmd:find("reboot") ~= nil, "no reboot: " .. cmd)
				assert_false(cmd:find("wget") ~= nil or cmd:find("curl") ~= nil,
					"no download command: " .. cmd)
			end
		end
	},
	{
		name = "inform packet: handle_response cmd set-locate sets st.locating",
		fn = function()
			local st = sample_state()
			local result = inform.handle_response('{"_type":"cmd","cmd":"set-locate"}', st)
			assert_true(st.locating, "locating true after set-locate")
			assert_true(result, "re-inform immediately after executing a command (fxkr protocol notes)")
		end
	},
	{
		name = "inform packet: handle_response cmd unset-locate clears st.locating",
		fn = function()
			local st = sample_state({locating = true})
			local result = inform.handle_response('{"_type":"cmd","cmd":"unset-locate"}', st)
			assert_false(st.locating, "locating false after unset-locate")
			assert_true(result, "re-inform immediately after executing a command")
		end
	},
	{
		name = "inform packet: Locate blinks the status LED and hands it back to the LED switch",
		fn = function()
			local calls, done = led_recorder()
			local ok, err = pcall(function()
				local st = sample_state({led_enabled = false})
				local cfg = {led = "green:power"}
				inform.handle_response('{"_type":"cmd","cmd":"set-locate"}', st, cfg)
				assert_eq(calls[1][1], "locate_start", "blink")
				assert_eq(calls[1][2], "green:power", "on the board's status LED")
				inform.handle_response('{"_type":"cmd","cmd":"unset-locate"}', st, cfg)
				assert_eq(calls[2][1], "locate_stop", "stop")
				assert_eq(calls[2][2], "green:power", "the same LED")
				assert_false(calls[2][3], "back to what the switch says: off")
				assert_false(st.locating, "no longer locating")
			end)
			done()
			if not ok then error(err, 0) end
		end
	},
	{
		name = "inform: at startup the old single-LED override is undone once, then the switch applies",
		fn = function()
			local calls, done = led_recorder(nil)
			local orig_save = inform._state.save
			local saved = 0
			inform._state.save = function() saved = saved + 1 end
			local ok, err = pcall(function()
				local st = sample_state({led_enabled = true, locating = true})
				inform._reapply_leds(st, {led = "green:power"})
				local names = {}
				for _, c in ipairs(calls) do names[#names + 1] = c[1] end
				assert_eq(table.concat(names, ","), "restore_status_leds,locate_stop,set_enabled",
					"hand back the old override, end the Locate, then apply the switch")
				assert_eq(calls[2][2], "green:power", "the Locate is ended on the status LED")
				assert_true(calls[3][2], "the switch as last pushed")
				assert_eq(st.led_scheme, 2, "marked, so it happens once")
				assert_false(st.locating, "a Locate does not survive a restart")
				assert_true(saved > 0, "and that is saved")

				for i = #calls, 1, -1 do calls[i] = nil end
				inform._reapply_leds(st, {led = "green:power"})
				assert_eq(#calls, 1, "the next start only applies the switch")
				assert_eq(calls[1][1], "set_enabled", "the switch, reapplied")

				-- Never pushed: the old scheme never touched an LED, and
				-- neither does this one.
				for i = #calls, 1, -1 do calls[i] = nil end
				local fresh = sample_state()
				inform._reapply_leds(fresh, {led = "green:power"})
				assert_eq(#calls, 0, "nothing at all")
				assert_eq(fresh.led_scheme, 2, "but marked")
			end)
			inform._state.save = orig_save
			done()
			if not ok then error(err, 0) end
		end
	},
	{
		name = "inform: a restart with openUF's snapshot in tmpfs skips the hand-back",
		fn = function()
			-- A snapshot means the new scheme already ran this boot: the LEDs
			-- are dark or blinking by its hand, and diag.sh must not relight
			-- them behind its back.
			local calls, done = led_recorder({order = {}, leds = {}})
			local orig_save = inform._state.save
			inform._state.save = function() end
			local ok, err = pcall(function()
				local st = sample_state({led_enabled = false})
				inform._reapply_leds(st, {led = "power:blue"})
				assert_eq(calls[1][1], "set_enabled", "straight to the switch")
				assert_false(calls[1][2], "off")
			end)
			inform._state.save = orig_save
			done()
			if not ok then error(err, 0) end
		end
	},
	{
		name = "inform packet: build_json passes dev.conf.hwassign to get_radio_table",
		fn = function()
			local seen = "not called"
			inform._ucihelper = {
				get_vap_table   = function() return {} end,
				get_radio_table = function(hwassign) seen = hwassign; return {} end,
			}
			inform.build_json(sample_state(), {
				net = {lan_cpueth = "eth0"},
				hwassign = {"radio0", "radio1"},
			})
			inform._ucihelper = nil
			assert_true(type(seen) == "table", "hwassign reached get_radio_table")
			assert_eq(seen[1], "radio0", "first radio name passed through")
			assert_eq(seen[2], "radio1", "second radio name passed through")
		end
	},
	{
		name = "inform packet: build_json passes no hwassign when local.lua sets none",
		fn = function()
			local seen, called = "sentinel", false
			inform._ucihelper = {
				get_vap_table   = function() return {} end,
				get_radio_table = function(hwassign) called = true; seen = hwassign; return {} end,
			}
			inform.build_json(sample_state(), {net = {lan_cpueth = "eth0"}})
			inform._ucihelper = nil
			assert_true(called, "get_radio_table still called")
			assert_nil(seen, "no hwassign -> nil, i.e. report every radio")
		end
	},
	{
		name = "inform packet: handle_response cmd block-sta adds the MAC, persists, reconciles, and deauths",
		fn = function()
			local st = sample_state()
			local reconciled, deauthed, denied
			local order = {}
			inform._firewall = {
				reconcile = function(macs) reconciled = macs end,
			}
			inform._ucihelper = {
				disconnect_station = function(mac) deauthed = mac end,
			}
			local result = inform.handle_response(
				'{"_type":"cmd","cmd":"block-sta","mac":"00:00:5e:00:53:01"}', st)
			inform._firewall = { reconcile = function() end }
			inform._ucihelper = nil
			assert_eq(#st.blocked_stas, 1, "one MAC persisted")
			assert_eq(st.blocked_stas[1], "00:00:5e:00:53:01", "correct MAC persisted")
			assert_eq(#reconciled, 1, "reconcile called with the updated list")
			assert_eq(reconciled[1], "00:00:5e:00:53:01", "reconcile sees the newly blocked MAC")
			assert_eq(deauthed, "00:00:5e:00:53:01", "disconnected from every VAP (disconnect_station)")
			assert_true(result, "re-inform immediately after executing a command")
		end
	},
	{
		name = "inform packet: handle_response cmd block-sta is idempotent for an already-blocked MAC",
		fn = function()
			local st = sample_state({blocked_stas = {"00:00:5e:00:53:01"}})
			inform._firewall = { reconcile = function() end }
			inform.handle_response('{"_type":"cmd","cmd":"block-sta","mac":"00:00:5e:00:53:01"}', st)
			inform._firewall = { reconcile = function() end }
			assert_eq(#st.blocked_stas, 1, "MAC not duplicated")
		end
	},
	{
		name = "inform packet: handle_response cmd unblock-sta removes the MAC and reconciles",
		fn = function()
			local st = sample_state({blocked_stas = {"00:00:5e:00:53:01", "aa:bb:cc:dd:ee:02"}})
			local reconciled, denied
			inform._firewall = {
				reconcile = function(macs) reconciled = macs end,
			}
			inform._deny_pending = false
			local result = inform.handle_response(
				'{"_type":"cmd","cmd":"unblock-sta","mac":"00:00:5e:00:53:01"}', st)
			inform._firewall = { reconcile = function() end }
			assert_eq(#st.blocked_stas, 1, "one MAC remains")
			assert_eq(st.blocked_stas[1], "aa:bb:cc:dd:ee:02", "the other MAC is untouched")
			assert_eq(#reconciled, 1, "reconcile called with the updated (shorter) list")
			assert_true(result, "re-inform immediately after executing a command")
		end
	},
	{
		name = "inform packet: handle_response cmd block-sta without a mac field is a safe no-op",
		fn = function()
			local st = sample_state()
			local called = false
			inform._firewall = {
				reconcile = function() called = true end,
			}
			inform.handle_response('{"_type":"cmd","cmd":"block-sta"}', st)
			inform._firewall = { reconcile = function() end }
			assert_true(st.blocked_stas == nil, "state untouched without a mac field in the command")
			assert_false(called, "firewall not touched without a mac field")
		end
	},
	{
		name = "inform packet: handle_response cmd re-informs immediately even for unhandled commands",
		fn = function()
			local st = sample_state()
			local result = inform.handle_response('{"_type":"cmd","cmd":"mfi-output"}', st)
			assert_true(result, "re-inform immediately regardless of which command was received")
		end
	},
	{
		name = "inform packet: handle_response cmd spectrum-scan builds spectrum_table from survey dump",
		fn = function()
			local st = sample_state()
			-- Save/restore everything this test stubs: these are module-level
			-- seams, and leaking them would make any later build_json/
			-- radio_stats test silently run against this test's fixtures.
			local orig_uci, orig_stats = inform._ucihelper, inform._sysinfo.radio_stats
			local orig_cache = inform._spectrum_cache
			inform._spectrum_cache = {}
			local orig_pf = inform._sysinfo.phy_frequencies
			inform._sysinfo.phy_frequencies = function() return nil end
			local popens = {}
			inform._ucihelper = {
				get_radio_table = function()
					return { { name = "radio0", channel = "6", ht = "HT40" } }
				end,
				get_ifname_for_radio = function() return "wlan0" end,
				_popen = function(cmd) popens[#popens + 1] = cmd; return "scan-ok\n" end,
			}
			inform._sysinfo.radio_stats = function()
				return {
					{ freq = 2437, noise = -95, channel_time = 5000, channel_time_busy = 1850 },
					{ freq = 2412, noise = -90, channel_time = 100,  channel_time_busy = 12 },
				}
			end

			local ok, err = pcall(function()
				local result = inform.handle_response('{"_type":"cmd","cmd":"spectrum-scan"}', st)
				assert_true(result, "re-inform immediately after executing a command")
				assert_eq(#popens, 0, "queued, not swept inside the command handler")
				assert_eq(drain_sweeps(), 1, "an unreadable channel list is one whole-band chunk")

				local cached = inform._spectrum_cache.radio0
				assert_true(cached ~= nil, "spectrum-scan cmd populates _spectrum_cache for the radio")
				assert_true(#cached.table == 2, "one spectrum_table entry per survey-dump frequency")
				assert_true(cached.table[1].channel == 6, "channel derived from 2437MHz")
				assert_true(cached.table[1].center_freq == 2437, "center_freq passed through from survey dump")
				assert_true(cached.table[1].utilization == 37, "utilization = channel_time_busy/channel_time * 100")
				assert_true(cached.table[1].interference == -95, "interference is best-effort noise-floor passthrough")
				-- One sweep, forced: ap-force guards against a driver that
				-- refuses to scan on a beaconing AP (ours do not; see
				-- provision.lua's force_scan), and its exit status is what is
				-- judged.
				assert_eq(#popens, 1, "one sweep")
				assert_contains(popens[1], "iw dev wlan0 scan ap-force", "forced")
			end)
			inform._ucihelper, inform._sysinfo.radio_stats = orig_uci, orig_stats
			inform._sysinfo.phy_frequencies = orig_pf
			inform._spectrum_cache = orig_cache
			if not ok then error(err, 0) end
		end
	},
	{
		name = "inform packet: Airtime Scan dwells 200 TU per channel and goes home in between",
		fn = function()
			local orig_uci, orig_stats = inform._ucihelper, inform._sysinfo.radio_stats
			local orig_pf, orig_cache, orig_sleep = inform._sysinfo.phy_frequencies, inform._spectrum_cache, inform._pause
			inform._spectrum_cache = {}
			inform._sysinfo.phy_frequencies = function()
				return {{freq = 2412, channel = 1}, {freq = 2437, channel = 6}, {freq = 2462, channel = 11}}
			end
			local popens, slept = {}, {}
			inform._pause = function(s) slept[#slept + 1] = s end
			inform._ucihelper = {
				get_radio_table = function() return {{name = "radio0", radio = "ng", channel = "6", ht = "HT20"}} end,
				get_ifname_for_radio = function() return "wlan0" end,
				_popen = function(cmd) popens[#popens + 1] = cmd; return "scan-ok\n" end,
			}
			inform._sysinfo.radio_stats = function()
				return {{freq = 2437, noise = -95, channel_time = 100, channel_time_busy = 10, in_use = true}}
			end
			local ok, err = pcall(function()
				inform.handle_response('{"_type":"cmd","cmd":"spectrum-scan"}', sample_state())
				assert_eq(drain_sweeps(), 1, "three channels are one chunk")
				assert_eq(#popens, 3, "one scan per channel")
				assert_contains(popens[1], "scan ap-force freq 2412 duration 200", "a 200 TU dwell on its own")
				assert_contains(popens[3], "freq 2462 duration 200", "every channel")
				assert_eq(#slept, 2, "home between scans, not after the last")
				assert_eq(slept[1], provision.SPECTRUM_HOME_S, "for SPECTRUM_HOME_S")
			end)
			inform._ucihelper, inform._sysinfo.radio_stats = orig_uci, orig_stats
			inform._sysinfo.phy_frequencies, inform._spectrum_cache, inform._pause = orig_pf, orig_cache, orig_sleep
			if not ok then error(err, 0) end
		end
	},
	{
		name = "inform packet: a refused spectrum sweep is logged and still reports the survey it has",
		fn = function()
			local st = sample_state()
			local orig_uci, orig_stats = inform._ucihelper, inform._sysinfo.radio_stats
			local orig_cache, orig_stderr = inform._spectrum_cache, io.stderr
			inform._spectrum_cache = {}
			local orig_pf = inform._sysinfo.phy_frequencies
			inform._sysinfo.phy_frequencies = function() return nil end
			local logged = {}
			io.stderr = {write = function(_, ...)
				for _, v in ipairs({...}) do logged[#logged + 1] = tostring(v) end
			end}
			inform._ucihelper = {
				get_radio_table = function() return { { name = "radio0", channel = "6", ht = "HT20" } } end,
				get_ifname_for_radio = function() return "wlan0" end,
				_popen = function() return "" end,   -- iw failed: no scan-ok
			}
			inform._sysinfo.radio_stats = function()
				return { { freq = 2437, noise = -95, channel_time = 100, channel_time_busy = 10 } }
			end
			local ok, err = pcall(function()
				inform.handle_response('{"_type":"cmd","cmd":"spectrum-scan"}', st)
				drain_sweeps()
			end)
			local cached = inform._spectrum_cache.radio0
			inform._ucihelper, inform._sysinfo.radio_stats = orig_uci, orig_stats
			inform._sysinfo.phy_frequencies = orig_pf
			inform._spectrum_cache, io.stderr = orig_cache, orig_stderr
			assert_true(ok, tostring(err))
			assert_contains(table.concat(logged), "spectrum-scan: iw refused to scan wlan0",
				"the refusal is visible, not silent")
			assert_true(cached ~= nil and #cached.table == 1, "the operating channel is still reported")
		end
	},
	{
		name = "inform packet: spectrum-scan keeps the pre-sweep noise when the post-sweep read is 0",
		fn = function()
			-- On real hardware the OPERATING channel's noise reads back as 0
			-- immediately after an `iw scan` sweep -- the radio has just
			-- returned from off-channel -- while the same channel reports
			-- -106 dBm moments later. 0 dBm is not a plausible noise floor,
			-- and this value goes to the controller as `interference`.
			local st = sample_state()
			local orig_uci, orig_stats = inform._ucihelper, inform._sysinfo.radio_stats
			local orig_cache = inform._spectrum_cache
			inform._spectrum_cache = {}
			local orig_pf = inform._sysinfo.phy_frequencies
			inform._sysinfo.phy_frequencies = function() return nil end
			local scanned = false
			inform._ucihelper = {
				get_radio_table = function()
					return { { name = "radio0", channel = "36", ht = "HT40" } }
				end,
				get_ifname_for_radio = function() return "wlan0" end,
				_popen = function(cmd)
					if tostring(cmd):match("scan") then scanned = true end
					return "scan-ok\n"
				end,
			}
			inform._sysinfo.radio_stats = function()
				if not scanned then
					-- pre-sweep: the operating channel has a real noise floor
					return {
						{ freq = 5180, noise = -106, channel_time = 1000, channel_time_busy = 10 },
						{ freq = 5200, noise = -105, channel_time = 46, channel_time_busy = 0 },
					}
				end
				-- post-sweep: operating channel's noise has gone to 0
				return {
					{ freq = 5180, noise = 0,    channel_time = 5000, channel_time_busy = 500 },
					{ freq = 5200, noise = -104, channel_time = 46, channel_time_busy = 0 },
				}
			end

			local ok, err = pcall(function()
				inform.handle_response('{"_type":"cmd","cmd":"spectrum-scan"}', st)
				drain_sweeps()
				local t = inform._spectrum_cache.radio0.table
				assert_eq(t[1].interference, -106,
					"operating channel keeps its pre-sweep noise floor, not 0")
				assert_eq(t[1].utilization, 10,
					"utilization still comes from the fresh post-sweep counters")
				assert_eq(t[2].interference, -104,
					"a valid post-sweep reading always wins over the pre-sweep one")
			end)
			inform._ucihelper, inform._sysinfo.radio_stats = orig_uci, orig_stats
			inform._sysinfo.phy_frequencies = orig_pf
			inform._spectrum_cache = orig_cache
			if not ok then error(err, 0) end
		end
	},
	{
		name = "inform packet: quick-scan defers its sweep and records the band asked for",
		fn = function()
			-- The controller sets quickscan_scanning itself when it queues
			-- the command, and every inform after overwrites it: a sweep run
			-- here would be over before any inform could say it was running.
			local orig_uci, orig_pending = inform._ucihelper, inform._quickscan_pending
			local popens = {}
			inform._quickscan_pending = nil
			inform._ucihelper = {
				get_radio_table = function() return { { name = "radio0", radio = "ng", ht = "HT20" } } end,
				get_ifname_for_radio = function() return "wlan0" end,
				_popen = function(cmd) popens[#popens + 1] = cmd; return "scan-ok\n" end,
			}
			local ok, err = pcall(function()
				local result = inform.handle_response(
					'{"_type":"cmd","cmd":"quick-scan","scan-band":1,"scan-bw":80}', sample_state())
				assert_true(result, "re-inform immediately, so the controller sees the scan at once")
				assert_eq(#popens, 0, "no sweep inside the command handler")
				assert_true(inform._quickscan_pending ~= nil, "the scan is pending")
				assert_eq(inform._quickscan_pending.band, "na", "scan-band 1 is BAND_NA")
				inform.handle_response('{"_type":"cmd","cmd":"quick-scan","scan-band":7}', sample_state())
				assert_eq(inform._quickscan_pending.band, nil, "an unknown band sweeps every radio")
			end)
			inform._ucihelper, inform._quickscan_pending = orig_uci, orig_pending
			if not ok then error(err, 0) end
		end
	},
	{
		name = "inform: a quick-scan reports scanning for one inform, then false with the results",
		fn = function()
			local orig = {
				build_json = inform.build_json, build_packet = inform.build_packet,
				http_post = inform.http_post, parse_packet = inform.parse_packet,
				reload = inform._reload_if_changed, rrm = inform._rrm_tick,
				uci = inform._ucihelper, stats = inform._sysinfo.radio_stats,
				cache = inform._spectrum_cache, pending = inform._quickscan_pending,
				pf = inform._sysinfo.phy_frequencies,
			}
			inform._sysinfo.phy_frequencies = function() return nil end
			inform._reload_if_changed = function(_, _, last) return last end
			inform._rrm_tick = function() return false end
			inform.build_packet = function() return "pkt" end
			inform._spectrum_cache, inform._quickscan_pending = {}, nil
			local popens = {}
			-- The blocker's resync runs every heartbeat, inside the lookup pass.
			local in_pass, resync_in_pass = false, nil
			inform._ucihelper = {
				get_radio_table = function()
					return { { name = "radio0", radio = "ng", ht = "HT20" },
						{ name = "radio1", radio = "na", ht = "HT80" } }
				end,
				get_ifname_for_radio = function(r) return r == "radio0" and "wlan0" or "wlan1" end,
				_popen = function(cmd) popens[#popens + 1] = cmd; return "scan-ok\n" end,
				begin_pass = function() in_pass = true end,
				end_pass = function() in_pass = false end,
				blocker_resync = function() resync_in_pass = in_pass end,
			}
			inform._sysinfo.radio_stats = function()
				return { { freq = 2437, noise = -95, channel_time = 100, channel_time_busy = 10 } }
			end
			-- What each inform carried: the flag report.lua reads, and whether
			-- the results were already there.
			local sent = {}
			inform.build_json = function()
				sent[#sent + 1] = {scanning = inform._quickscan_pending ~= nil,
					results = inform._spectrum_cache.radio0 ~= nil}
				return "{}"
			end
			local answers = {}
			local post_ok = true
			inform.http_post = function() if post_ok then return "body" end return nil, "timeout" end
			inform.parse_packet = function() return table.remove(answers, 1) or '{"_type":"noop"}' end

			local ok, err = pcall(function()
				local ctx = {interval = 10, backoff = 10}
				local st = sample_state()
				answers[1] = '{"_type":"cmd","cmd":"quick-scan","scan-band":0,"scan-bw":20}'
				assert_eq(inform._tick(st, nil, nil, ctx), 0, "the command is answered at once")
				assert_eq(sent[1].scanning, false, "the inform that fetched the command: not yet")
				assert_eq(resync_in_pass, true, "the blocker resync ran, inside the pass")

				-- A failed POST: the controller never saw the flag, so no sweep.
				post_ok = false
				inform._tick(st, nil, nil, ctx)
				post_ok = true
				assert_eq(sent[2].scanning, true, "scanning while pending")
				assert_eq(#popens, 0, "not swept before the controller has seen it scanning")
				assert_eq(inform._quickscan_pending.reported, nil, "an unsent flag is not reported")

				assert_eq(inform._tick(st, nil, nil, ctx), 0, "the sweep is due: inform again at once")
				assert_eq(sent[3].scanning, true, "this one reaches the controller")
				assert_eq(#popens, 0, "and still nothing swept")

				assert_eq(inform._tick(st, nil, nil, ctx), 10, "back to the heartbeat")
				assert_eq(sent[4].scanning, false, "the next inform says done")
				assert_eq(sent[4].results, true, "and carries the results in the same inform")
				assert_eq(#popens, 1, "one sweep")
				assert_contains(popens[1], "wlan0", "the 2.4 GHz radio asked for")
				assert_true(inform._spectrum_cache.radio1 == nil, "the 5 GHz radio was not swept")

				inform._tick(st, nil, nil, ctx)
				assert_eq(#popens, 1, "a scan is swept once")
			end)
			inform.build_json, inform.build_packet, inform.http_post, inform.parse_packet =
				orig.build_json, orig.build_packet, orig.http_post, orig.parse_packet
			inform._reload_if_changed, inform._rrm_tick = orig.reload, orig.rrm
			inform._ucihelper, inform._sysinfo.radio_stats = orig.uci, orig.stats
			inform._spectrum_cache, inform._quickscan_pending = orig.cache, orig.pending
			inform._sysinfo.phy_frequencies = orig.pf
			if not ok then error(err, 0) end
		end
	},
	{
		name = "inform: every heartbeat gives the dfs-reset service the clock, the reported radios and the readers",
		fn = function()
			local orig = {
				build_json = inform.build_json, build_packet = inform.build_packet,
				http_post = inform.http_post, parse_packet = inform.parse_packet,
				reload = inform._reload_if_changed, rrm = inform._rrm_tick, dfs = inform._dfsreset,
				time = inform._time,
			}
			inform._reload_if_changed = function(_, _, last) return last end
			inform._rrm_tick = function() return false end
			inform.build_json = function() return "{}" end
			inform.build_packet = function() return "pkt" end
			inform.http_post = function() return "body" end
			inform.parse_packet = function() return '{"_type":"noop"}' end
			inform._time = function() return 4242 end
			local got
			inform._dfsreset = {tick = function(...) got = {...} return 0 end}
			local ok, err = pcall(function()
				inform._tick(sample_state(), {hwassign = {"radio1"}}, nil, {interval = 10, backoff = 10})
				assert_true(got ~= nil, "the service runs on a heartbeat")
				assert_eq(got[1], 4242, "with the daemon's clock")
				assert_eq(got[2][1], "radio1", "and the radios the daemon reports")
				assert_eq(got[3], inform._ucihelper, "and ucihelper")
				assert_eq(got[4], inform._sysinfo, "and sysinfo")
			end)
			inform.build_json, inform.build_packet, inform.http_post, inform.parse_packet =
				orig.build_json, orig.build_packet, orig.http_post, orig.parse_packet
			inform._reload_if_changed, inform._rrm_tick, inform._dfsreset = orig.reload, orig.rrm, orig.dfs
			inform._time = orig.time
			if not ok then error(err, 0) end
		end
	},
	{
		name = "inform: each heartbeat feeds the VAPs to hosthints, the lease file once a minute",
		fn = function()
			local orig = {
				build_json = inform.build_json, build_packet = inform.build_packet,
				http_post = inform.http_post, parse_packet = inform.parse_packet,
				reload = inform._reload_if_changed, rrm = inform._rrm_tick,
				time = inform._time, vaps = inform._last_vap_by_ifname,
			}
			local calls, now = {}, 1000
			inform._hosthints = {
				ensure = function(v, force) calls[#calls + 1] = {"ensure", v, force} end,
				publish = function(t) calls[#calls + 1] = {"publish", t} end,
			}
			inform._hosthints_check, inform._hosthints_next = nil, nil
			inform._time = function() return now end
			inform._reload_if_changed = function(_, _, last) return last end
			inform._rrm_tick = function() return false end
			inform.build_json = function() return "{}" end
			inform.build_packet = function() return "pkt" end
			inform.http_post = function() return "body" end
			inform.parse_packet = function() return '{"_type":"noop"}' end
			local vaps = {["phy0-ap0"] = {}}
			inform._last_vap_by_ifname = vaps
			local ok, err = pcall(function()
				local ctx = {interval = 10, backoff = 10}
				inform._tick(sample_state(), nil, nil, ctx)
				now = 1010
				inform._tick(sample_state(), nil, nil, ctx)
				assert_eq(#calls, 3, "ensure twice, publish once")
				assert_eq(calls[1][1], "ensure"); assert_true(calls[1][2] == vaps, "the heartbeat's VAPs")
				assert_eq(calls[1][3], true, "the first check is forced")
				assert_eq(calls[2][1], "publish"); assert_eq(calls[2][2], 1000)
				assert_eq(calls[3][1], "ensure"); assert_eq(calls[3][3], false, "then only on a change")
			end)
			inform._hosthints, inform._hosthints_check, inform._hosthints_next = nil, nil, nil
			inform.build_json, inform.build_packet, inform.http_post, inform.parse_packet =
				orig.build_json, orig.build_packet, orig.http_post, orig.parse_packet
			inform._reload_if_changed, inform._rrm_tick = orig.reload, orig.rrm
			inform._time, inform._last_vap_by_ifname = orig.time, orig.vaps
			if not ok then error(err, 0) end
		end
	},
	{
		name = "inform: a quick-scan sweeps in chunks, scanning until the last one, which carries the results",
		fn = function()
			-- A whole band in one `iw scan` silences an AP-only radio for
			-- seconds and its clients roam away; four channels a chunk, a
			-- chunk at most every SWEEP_CHUNK_GAP seconds.
			local orig = {
				build_json = inform.build_json, build_packet = inform.build_packet,
				http_post = inform.http_post, parse_packet = inform.parse_packet,
				reload = inform._reload_if_changed, rrm = inform._rrm_tick, time = inform._time,
				uci = inform._ucihelper, stats = inform._sysinfo.radio_stats,
				pf = inform._sysinfo.phy_frequencies,
				cache = inform._spectrum_cache, pending = inform._quickscan_pending,
				jobs = inform._scan_jobs, next_chunk = inform._scan_next_chunk,
			}
			local clock = 1000
			inform._time = function() return clock end
			inform._reload_if_changed = function(_, _, last) return last end
			inform._rrm_tick = function() return false end
			inform.build_packet = function() return "pkt" end
			inform._spectrum_cache, inform._quickscan_pending = {}, nil
			inform._scan_jobs, inform._scan_next_chunk = {}, 0
			local popens = {}
			inform._ucihelper = {
				get_radio_table = function() return { { name = "radio0", radio = "ng", ht = "HT20" } } end,
				get_ifname_for_radio = function() return "wlan0" end,
				_popen = function(cmd) popens[#popens + 1] = cmd; return "scan-ok\n" end,
			}
			-- Six 2.4 GHz channels, and one of another band a multi-band phy
			-- might list, which a 2.4 GHz sweep leaves alone.
			inform._sysinfo.phy_frequencies = function()
				return {
					{freq = 2412, channel = 1}, {freq = 2417, channel = 2},
					{freq = 5180, channel = 36}, {freq = 2422, channel = 3},
					{freq = 2427, channel = 4}, {freq = 2432, channel = 5},
					{freq = 2437, channel = 6},
				}
			end
			-- The survey after each chunk: only the channels it visited (a
			-- driver may age the others out) and the operating one.
			inform._sysinfo.radio_stats = function()
				local last = popens[#popens] or ""
				local out = { { freq = 2437, noise = -95, channel_time = 100, channel_time_busy = 10, in_use = true } }
				for f in last:gmatch("(%d%d%d%d)") do
					if tonumber(f) ~= 2437 then
						out[#out + 1] = { freq = tonumber(f), noise = -90, channel_time = 50, channel_time_busy = 5 }
					end
				end
				-- ...or still list an earlier chunk's channel, with counters
				-- that no longer describe that chunk's dwell.
				if last:find("2432", 1, true) then
					out[#out + 1] = { freq = 2412, noise = -90, channel_time = 50, channel_time_busy = 50 }
				end
				return out
			end
			local sent = {}
			inform.build_json = function()
				local c = inform._spectrum_cache.radio0
				sent[#sent + 1] = {scanning = inform._quickscan_pending ~= nil,
					rows = c and #c.table or 0}
				return "{}"
			end
			local answers = {}
			inform.http_post = function() return "body" end
			inform.parse_packet = function() return table.remove(answers, 1) or '{"_type":"noop"}' end

			local ok, err = pcall(function()
				local ctx = {interval = 10, backoff = 10}
				local st = sample_state()
				answers[1] = '{"_type":"cmd","cmd":"quick-scan","scan-band":0,"scan-bw":20}'
				assert_eq(inform._tick(st, nil, nil, ctx), 0, "the command is answered at once")
				assert_eq(inform._tick(st, nil, nil, ctx), 0, "scanning reported: the sweep starts at once")
				assert_eq(sent[2].scanning, true, "the controller sees it scanning")
				assert_eq(#popens, 0, "nothing swept yet")

				assert_eq(inform._tick(st, nil, nil, ctx), provision.SWEEP_CHUNK_GAP,
					"chunks left: the next heartbeat comes after the chunk gap")
				assert_eq(#popens, 1, "one chunk")
				assert_contains(popens[1], "scan ap-force freq 2412 2417 2422 2427 ", "the first four channels")
				assert_eq(sent[3].scanning, true, "still scanning after the first chunk")

				assert_eq(inform._tick(st, nil, nil, ctx), provision.SWEEP_CHUNK_GAP, "still a chunk left")
				assert_eq(#popens, 1, "no chunk before the gap has passed")
				assert_eq(sent[4].scanning, true, "and still scanning")

				clock = clock + provision.SWEEP_CHUNK_GAP
				assert_eq(inform._tick(st, nil, nil, ctx), 10, "done: back to the heartbeat")
				assert_eq(#popens, 2, "the second chunk")
				assert_contains(popens[2], "scan ap-force freq 2432 2437 ", "the remaining two")
				assert_true(not popens[1]:find("5180", 1, true) and not popens[2]:find("5180", 1, true),
					"the other band's channel is not swept")
				assert_eq(sent[5].scanning, false, "the inform after the last chunk says done")
				assert_eq(sent[5].rows, 6, "and carries every channel, the first chunk's included")
				local by_freq = {}
				for _, r in ipairs(inform._spectrum_cache.radio0.table) do by_freq[r.center_freq] = r end
				assert_eq(by_freq[2412].utilization, 10, "an earlier chunk's channel keeps its own chunk's reading")
				assert_eq(by_freq[2437].utilization, 10, "the operating channel's row is there once")

				clock = clock + 100
				inform._tick(st, nil, nil, ctx)
				assert_eq(#popens, 2, "a scan is swept once")
			end)
			inform.build_json, inform.build_packet, inform.http_post, inform.parse_packet =
				orig.build_json, orig.build_packet, orig.http_post, orig.parse_packet
			inform._reload_if_changed, inform._rrm_tick, inform._time = orig.reload, orig.rrm, orig.time
			inform._ucihelper, inform._sysinfo.radio_stats = orig.uci, orig.stats
			inform._sysinfo.phy_frequencies = orig.pf
			inform._spectrum_cache, inform._quickscan_pending = orig.cache, orig.pending
			inform._scan_jobs, inform._scan_next_chunk = orig.jobs, orig.next_chunk
			if not ok then error(err, 0) end
		end
	},
	{
		name = "inform packet: a sweep asked again keeps its progress; another command's replaces it",
		fn = function()
			local orig_uci, orig_pf = inform._ucihelper, inform._sysinfo.phy_frequencies
			local orig_jobs = inform._scan_jobs
			inform._scan_jobs = {}
			inform._ucihelper = {
				get_radio_table = function()
					return { { name = "radio0", radio = "ng" }, { name = "radio1", radio = "na" } }
				end,
				get_ifname_for_radio = function(r) return r == "radio0" and "wlan0" or "wlan1" end,
			}
			inform._sysinfo.phy_frequencies = function(ifname)
				if ifname == "wlan0" then return { {freq = 2412}, {freq = 2437} } end
				return nil
			end
			local ok, err = pcall(function()
				assert_eq(provision.spectrum_sweep(inform, "spectrum-scan"), 2, "both radios queued")
				assert_eq(#inform._scan_jobs[1].freqs, 2, "the channel list where it can be read")
				assert_true(inform._scan_jobs[2].freqs == nil, "none where it cannot: one whole-band chunk")
				inform._scan_jobs[1].next = 2
				assert_eq(provision.spectrum_sweep(inform, "spectrum-scan", "ng"), 1, "asked again")
				assert_eq(inform._scan_jobs[1].next, 2, "the running sweep keeps its progress")
				assert_eq(#inform._scan_jobs, 2, "no second job for the same radio")
				provision.spectrum_sweep(inform, "quick-scan", "ng")
				assert_eq(inform._scan_jobs[1].who, "quick-scan", "a different command replaces it in place")
				assert_eq(inform._scan_jobs[1].next, 1, "from the start")
				assert_true(provision.sweep_active(inform, "quick-scan"), "quick-scan active")
				assert_true(provision.sweep_active(inform, "spectrum-scan"), "radio1's spectrum-scan still is")
			end)
			inform._ucihelper, inform._sysinfo.phy_frequencies = orig_uci, orig_pf
			inform._scan_jobs = orig_jobs
			if not ok then error(err, 0) end
		end
	},
	{
		name = "inform packet: scan and scan_band queue a sweep of the radios they name",
		fn = function()
			local orig_uci, orig_pf = inform._ucihelper, inform._sysinfo.phy_frequencies
			local orig_jobs = inform._scan_jobs
			inform._ucihelper = {
				get_radio_table = function()
					return { { name = "radio0", radio = "ng" }, { name = "radio1", radio = "na" } }
				end,
				get_ifname_for_radio = function(r) return r == "radio0" and "wlan0" or "wlan1" end,
			}
			inform._sysinfo.phy_frequencies = function() return nil end
			local function radios_for(body)
				inform._scan_jobs = {}
				inform.handle_response(body, {})
				local out = {}
				for _, job in ipairs(inform._scan_jobs) do
					assert_true(job.who == "scan" or job.who == "scan_band", "queued under its own name")
					out[#out + 1] = job.radio.name
				end
				return table.concat(out, ",")
			end
			local ok, err = pcall(function()
				assert_eq(radios_for('{"_type":"cmd","cmd":"scan_band","band":"na"}'), "radio1", "scan_band by band")
				assert_eq(radios_for('{"_type":"cmd","cmd":"scan","radio_name":"radio0"}'), "radio0", "scan by radio_name")
				assert_eq(radios_for('{"_type":"cmd","cmd":"scan","freq":"5180"}'), "radio1", "scan by freq's band")
				assert_eq(radios_for('{"_type":"cmd","cmd":"scan","type":"active"}'), "radio0,radio1", "scan: every radio")
			end)
			inform._ucihelper, inform._sysinfo.phy_frequencies = orig_uci, orig_pf
			inform._scan_jobs = orig_jobs
			if not ok then error(err, 0) end
		end
	},
	{
		name = "inform packet: block-sta puts the MAC into hostapd's deny list on every BSS, then keeps checking",
		fn = function()
			local orig_fw, orig_uci, orig_pending = inform._firewall, inform._ucihelper, inform._deny_pending
			local orig_save = inform._state.save
			local denied
			inform._firewall = {
				reconcile = function() end,
				deny_sync = function(macs, bsses) denied = {macs = macs, bsses = bsses}; return true end,
			}
			inform._ucihelper = {
				ap_ifnames = function() return {"phy0-ap0", "phy0-ap0.20", "phy1-ap0"} end,
				bss_ifname = function(n) return (n:gsub("%.%d+$", "")) end,
				disconnect_station = function() end,
			}
			inform._state.save = function() end
			inform._deny_pending = false
			local ok, err = pcall(function()
				local st = {blocked_stas = {}}
				inform.handle_response('{"_type":"cmd","cmd":"block-sta","mac":"00:00:5e:00:53:01"}', st)
				assert_eq(table.concat(denied.macs, ","), "00:00:5e:00:53:01", "the blocked MAC")
				assert_eq(table.concat(denied.bsses, ","), "phy0-ap0,phy1-ap0", "every BSS, VLAN netdev folded")
				assert_true(inform._deny_pending, "looked at again next tick, as deny_sync asked")
				denied = nil
				inform._block_resync(st)
				assert_true(denied ~= nil, "the tick re-syncs while anything is blocked")
			end)
			inform._firewall, inform._ucihelper, inform._deny_pending = orig_fw, orig_uci, orig_pending
			inform._state.save = orig_save
			if not ok then error(err, 0) end
		end
	},
	{
		-- The controller sends rate-update for any client with a WiFi Speed
		-- Limit profile of its own, not only portal guests: each time it
		-- connects, roams or reconnects (the qos_policy_applied latch) and
		-- when the profile changes. update_sta_qosrate takes it for any
		-- associated station, and -1 lifts that station's cap.
		name = "inform packet: rate-update keeps a per-client limit for any associated client",
		fn = function()
			local save, saves = inform._state.save, 0
			inform._state.save = function() saves = saves + 1 end
			local real_sh, synced = inform._shaper, {}
			inform._shaper = {sync = function(d) synced[#synced + 1] = d end}
			local ok, err = pcall(function()
				local st = sample_state({})
				inform._shape_obs = {complete = true,
					by_ifname = {wlan0 = {down = 5000, macs = {"de:ad:be:ef:00:02"}}},
					where = {["de:ad:be:ef:00:02"] = "wlan0"}, conn = {["de:ad:be:ef:00:02"] = 30}}
				local function upd(mac, ul, dl)
					inform.handle_response(cjson.encode({_type = "cmd", cmd = "rate-update", mac = mac,
						ul_max = ul, ul_min = 64, dl_max = dl, dl_min = 64}), st)
				end
				upd("DE:AD:BE:EF:00:02", 2048, 4096)
				assert_eq(st.sta_rates["de:ad:be:ef:00:02"].up, 2048, "upload kbps")
				assert_eq(st.sta_rates["de:ad:be:ef:00:02"].down, 4096, "download kbps")
				assert_eq(saves, 1, "persisted")
				assert_eq(#synced, 1, "applied at once")
				assert_eq(synced[1].wlan0.down.stas["de:ad:be:ef:00:02"], 4096, "replacing the WLAN's 5000")
				upd("de:ad:be:ef:00:02", 2048, 4096)
				assert_eq(saves, 1, "a repeat changes nothing")
				assert_eq(#synced, 1, "and applies nothing")
				upd("de:ad:be:ef:00:02", -1, 4096)
				assert_eq(st.sta_rates["de:ad:be:ef:00:02"].up, -1, "-1 is kept: it lifts the cap")
				upd("de:ad:be:ef:00:02", nil, 0)
				assert_eq(st.sta_rates["de:ad:be:ef:00:02"].down, -1, "missing or 0 is -1 too")
				assert_eq(synced[#synced].wlan0.down.stas["de:ad:be:ef:00:02"], 0, "uncapped under the WLAN limit")
				local before = saves
				upd("de:ad:be:ef:00:03", 2048, 4096)
				assert_nil(st.sta_rates["de:ad:be:ef:00:03"], "not associated here: ignored, as the firmware does")
				assert_eq(saves, before, "not even stored")
				upd("x;reboot", 1, 1)
				assert_nil(st.sta_rates["x;reboot"])
				inform._shape_obs = nil
				upd("de:ad:be:ef:00:04", 512, 512)
				assert_eq(st.sta_rates["de:ad:be:ef:00:04"].down, 512, "before the first heartbeat: kept")
			end)
			inform._state.save, inform._shaper, inform._shape_obs = save, real_sh, nil
			if not ok then error(err, 0) end
		end
	},
	{
		name = "inform packet: _shaper_resync shapes each listed client at its WLAN's limit or its own",
		fn = function()
			local save = inform._state.save
			inform._state.save = function() end
			local real_sh, got = inform._shaper, nil
			inform._shaper = {sync = function(d) got = d end}
			local ok, err = pcall(function()
				local A, B, C = "de:ad:be:ef:00:0a", "de:ad:be:ef:00:0b", "de:ad:be:ef:00:0c"
				local st = sample_state({sta_rates = {[B] = {up = 300, down = -1}, [C] = {up = -1, down = 200}}})
				inform._sta_conn = {}
				inform._shape_obs = {complete = true,
					by_ifname = {
						wlan0 = {down = 5000, up = 1000, macs = {A, B}},
						wlan1 = {macs = {C}},
						wlan2 = {macs = {"de:ad:be:ef:00:0d"}},
					},
					where = {[A] = "wlan0", [B] = "wlan0", [C] = "wlan1", ["de:ad:be:ef:00:0d"] = "wlan2"},
					conn = {[A] = 10, [B] = 10, [C] = 10}}
				assert_true(inform._shaper_resync(st))
				assert_eq(got.wlan0.down.default, 5000, "the WLAN's limit for new clients")
				assert_eq(got.wlan0.down.stas[A], 5000, "A at the WLAN's limit, in its own class")
				assert_eq(got.wlan0.up.stas[A], 1000)
				assert_eq(got.wlan0.down.stas[B], 0, "B's own -1: uncapped")
				assert_eq(got.wlan0.up.stas[B], 300, "B's own upload limit")
				assert_eq(got.wlan1.down.stas[C], 200, "a client's download limit alone, on an unlimited WLAN")
				assert_nil(got.wlan1.down.default)
				assert_nil(got.wlan2, "no limit anywhere: not shaped")
			end)
			inform._state.save, inform._shaper, inform._shape_obs = save, real_sh, nil
			if not ok then error(err, 0) end
		end
	},
	{
		name = "inform packet: a client's own limit lasts one association",
		fn = function()
			local save, saves = inform._state.save, 0
			inform._state.save = function() saves = saves + 1 end
			local real_sh = inform._shaper
			inform._shaper = {sync = function() end}
			local ok, err = pcall(function()
				local A, B = "de:ad:be:ef:00:0a", "de:ad:be:ef:00:0b"
				local st = sample_state({sta_rates = {[A] = {up = 300, down = 300}, [B] = {up = 1, down = 1}}})
				inform._sta_conn = {}
				local function obs(complete, conn)
					local where, macs = {}, {}
					for m in pairs(conn) do where[m] = "wlan0"; macs[#macs + 1] = m end
					inform._shape_obs = {complete = complete, by_ifname = {wlan0 = {macs = macs}},
						where = where, conn = conn}
				end
				obs(true, {[A] = 100, [B] = 100})
				inform._shaper_resync(st)
				assert_true(st.sta_rates[A] and st.sta_rates[B], "both still connected")
				assert_eq(saves, 0, "nothing changed")
				obs(true, {[A] = 110})
				inform._shaper_resync(st)
				assert_nil(st.sta_rates[B], "B left: its limit goes")
				assert_eq(saves, 1, "persisted")
				obs(false, {})
				inform._shaper_resync(st)
				assert_true(st.sta_rates[A] ~= nil, "a listing that failed proves nothing: A's kept")
				obs(true, {[A] = 5})
				inform._shaper_resync(st)
				assert_nil(st.sta_rates, "A's connected time dropped: a new association, the limit goes")
			end)
			inform._state.save, inform._shaper, inform._shape_obs = save, real_sh, nil
			inform._sta_conn = {}
			if not ok then error(err, 0) end
		end
	},
	{
		name = "inform packet: build_json hands each netdev's stations and limits to the shaper",
		fn = function()
			local orig_si, orig_uci = inform._sysinfo, inform._ucihelper
			local ok, err = pcall(function()
				inform._sysinfo = setmetatable({sta_table = function(ifname)
					if ifname == "wlan0" then return {{mac = "DE:AD:BE:EF:00:0A", connected_sec = 42}} end
					if ifname == "wlan0.10" then return {{mac = "de:ad:be:ef:00:0b", connected_sec = 7}} end
					error("iw failed")
				end}, {__index = orig_si})
				inform._ucihelper = setmetatable({
					get_vap_table = function()
						return {
							{name = "a", essid = "corp", radio_name = "radio0", radio = "ng", usage = "user",
							 ratelimit_down = 5000, ratelimit_up = 1000},
							{name = "b", essid = "iot", radio_name = "radio0", radio = "ng", usage = "user"},
						}
					end,
					get_ifnames_for_vap = function(_, essid)
						if essid == "corp" then return {"wlan0", "wlan0.10"} end
						return {"wlan1"}
					end,
				}, {__index = orig_uci})
				local out = cjson.decode(inform.build_json(sample_state({adopted = true}), {}, nil))
				local o = inform._shape_obs
				assert_eq(o.by_ifname.wlan0.down, 5000, "the WLAN's limits on each of its netdevs")
				assert_eq(o.by_ifname["wlan0.10"].up, 1000, "a VLAN netdev's too")
				assert_eq(o.by_ifname.wlan0.macs[1], "de:ad:be:ef:00:0a", "lower-cased")
				assert_eq(o.where["de:ad:be:ef:00:0b"], "wlan0.10", "shaped where it is listed")
				assert_eq(o.conn["de:ad:be:ef:00:0a"], 42)
				assert_false(o.complete, "wlan1's listing failed")
				for _, v in ipairs(out.vap_table or {}) do
					assert_nil(v.ratelimit_down, "internal: never sent")
					assert_nil(v.ratelimit_up)
				end
			end)
			inform._sysinfo, inform._ucihelper, inform._shape_obs = orig_si, orig_uci, nil
			if not ok then error(err, 0) end
		end
	},
	{
		name = "inform packet: setdefault keeps the inform URL that reached the controller",
		fn = function()
			-- The default names the controller by host name, and an L3
			-- re-adoption over it fails (HTTP 400, "invalid inform_ip").
			local st = sample_state({adopted = true, inform_url = "http://192.0.2.1:8080/inform"})
			inform.handle_response('{"_type":"setdefault"}', st)
			assert_false(st.adopted, "reset")
			assert_eq(st.inform_url, "http://192.0.2.1:8080/inform", "kept in memory")
			assert_eq(inform._state.load().inform_url, "http://192.0.2.1:8080/inform", "and on disk")
		end
	},
	{
		name = "inform: Forget puts UCI back the way it was before the controller's push",
		fn = function()
			-- UniFi firmware answers setdefault with a factory reset (no SSID,
			-- no VLAN); openUF undoes its own writes instead of rebooting.
			local ucihelper, db = new_apply_env()
			local c = ucihelper._uci.cursor()
			c:set("wireless", "radio0", "channel", "6")
			-- The user's own SSID, which use_only_unifi_wlan switches off.
			c:set("wireless", "default_radio0", "wifi-iface")
			c:set("wireless", "default_radio0", "device", "radio0")
			c:set("wireless", "default_radio0", "ssid", "Mine")
			-- A hand-tuned rate on a radio openUF never rate-managed.
			c:set("wireless", "radio1", "basic_rate", {"6000"})
			c:set("network", "lan", "interface")
			c:set("network", "lan", "device", "br-lan")
			local function dump(t)
				local out = {}
				for cfgname, secs in pairs(t) do
					for name, sec in pairs(secs) do
						for k, v in pairs(sec) do
							if type(v) == "table" then v = table.concat(v, ",") end
							out[#out + 1] = cfgname .. "." .. name .. "." .. k .. "=" .. tostring(v)
						end
					end
				end
				table.sort(out)
				return table.concat(out, "\n")
			end
			local before = dump(db)

			local cmds = {}
			ucihelper._run_cmd = function(cmd) cmds[#cmds + 1] = cmd; return true end
			local rt, vt = inform._parse_wifi_system_cfg(
				"radio.1.phyname=radio0\nradio.1.channel=6\n"
				.. "stamgr.1.status=true\nstamgr.1.radio=ng\n"
				.. "stamgr.1.minrssi.status=true\nstamgr.1.minrssi.rssi=15\n"
				.. "stamgr.1.loadbalance.status=true\nstamgr.1.loadbalance.maxsta=3\n"
				.. "aaa.1.ssid=IoT\naaa.1.wpa=2\naaa.1.wpa.key.1.mgmt=WPA-PSK\n"
				.. "aaa.1.br.devname=br0.20\n"
				.. "wireless.1.ssid=IoT\nwireless.1.parent=radio0\n"
				.. "wireless.1.minrate_data=12000\nwireless.1.minrate_cck_rates.status=false\n")
			ucihelper.apply_config({radio_table = rt, vap_table = vt},
				{net = {lan_cpueth = "eth0"}, config = {use_only_unifi_wlan = true, own_config = false}})
			assert_eq(db.wireless.default_radio0.disabled, "1", "push: the user's SSID is off")
			assert_eq(db.wireless.radio0.openuf_rates, "1", "push: rates managed")
			assert_eq(db.wireless.radio0.loadbalance_maxsta, "3", "push: load balance cap")
			assert_not_nil(db.network.openuf_vlan20, "push: the VLAN 20 network")

			cmds = {}
			ucihelper.forget()
			-- set_wlan_exclusive leaves its stamp at "0", which is how it
			-- marks a section it switched back on.
			assert_eq(db.wireless.default_radio0.disabled, "0", "the user's SSID is back on")
			db.wireless.default_radio0.disabled = nil
			db.wireless.default_radio0.openuf_autodisabled = nil
			assert_eq(dump(db), before, "every other write is undone, hand-made options kept")
			assert_eq(table.concat(cmds, "|"),
				"/etc/init.d/network reload 2>/dev/null|wifi reload", "network, then wireless")
		end
	},
	{
		name = "inform: Forget tears down per-port VLANs, steering and the LED from the pre-reset state",
		fn = function()
			local orig = {sv = inform._switchvlan, us = inform._usteer, uh = inform._ucihelper,
				led = inform._led, fw = inform._firewall, mtime = inform._state_mtime,
				load = inform._state.load, stderr = io.stderr}
			io.stderr = {write = function() end}
			local restored, steer, forgot, leds = {}, {}, 0, {}
			inform._switchvlan = {restore = function(st) restored[#restored + 1] = st.dsa_brlan_ports end}
			inform._usteer = {set_enabled = function(on, _, ra) steer[#steer + 1] = tostring(on) .. tostring(ra) end}
			inform._ucihelper = {forget = function() forgot = forgot + 1 end}
			inform._led = {set_enabled = function(on) leds[#leds + 1] = on end}
			inform._firewall = {reconcile = function() end}
			local ledger = {lan = "lan1 lan2"}
			local ok, err = pcall(inform.handle_response, '{"_type":"setdefault"}',
				sample_state({adopted = true, dsa_brlan_ports = ledger, led_enabled = false}),
				{config = {}})
			inform._state_mtime = function() return "reset" end
			inform._state.load = function() return {adopted = false} end
			local ok2, err2 = pcall(inform._reload_if_changed,
				sample_state({adopted = true, dsa_brlan_ports = ledger, led_enabled = true}),
				{config = {}}, "before")
			inform._switchvlan, inform._usteer, inform._ucihelper, inform._led, inform._firewall,
				inform._state_mtime, inform._state.load, io.stderr =
				orig.sv, orig.us, orig.uh, orig.led, orig.fw, orig.mtime, orig.load, orig.stderr
			inform._controller_interval = nil
			assert_true(ok, tostring(err))
			assert_true(ok2, tostring(err2))
			assert_eq(#restored, 2, "per-port VLAN restored on both paths")
			assert_eq(restored[1], ledger, "from the ledger the reset cleared (setdefault)")
			assert_eq(restored[2], ledger, "and on reset-inform")
			assert_eq(table.concat(steer, ","), "falsefalse,falsefalse", "band steering and roaming assistant off")
			assert_eq(forgot, 2, "the WLANs are torn down on both paths")
			assert_eq(#leds, 1, "only the LED the controller switched off comes back on")
			assert_true(leds[1], "on")
		end
	},
	{
		name = "inform packet: _block_resync syncs hostapd every tick only while a sync is pending",
		fn = function()
			-- hostapd's deny list is runtime-only. While a sync has not
			-- settled (a BSS that did not answer, a change to read back) it
			-- runs every tick, also once the ledger is empty, until a pass
			-- finds nothing left to clean.
			local calls, answer, now = {}, true, 1000
			local real_time = inform._time
			inform._time = function() return now end
			inform._firewall = {reconcile = function() end, deauth = function() end,
				hostapd_sockets = function() return "s" end,
				deny_sync = function(macs, bsses)
					calls[#calls + 1] = table.concat(macs, ",") .. "@" .. table.concat(bsses, ",")
					return answer
				end}
			inform._ucihelper = bss_mock()
			inform._deny_at, inform._deny_socks, inform._deny_settle = nil, nil, nil
			local st = sample_state({blocked_stas = {"00:00:5e:00:53:01"}})
			inform._deny_pending = false
			assert_true(inform._block_resync(st), "first look: synced")
			assert_eq(calls[1], "00:00:5e:00:53:01@phy0-ap0,phy0-ap1,phy1-ap0", "on every BSS")
			assert_true(inform._block_resync(st), "that pass asked for another: synced the same second")
			st.blocked_stas = {}
			assert_true(inform._block_resync(st), "empty but pending from the last pass: synced")
			answer = false
			assert_true(inform._block_resync(st), "still pending (that pass changed something): synced")
			assert_false(inform._block_resync(st), "a clean pass: nothing more to do")
			now = now + 3600
			assert_false(inform._block_resync(st), "nothing blocked, nothing pending: never")
			assert_eq(#calls, 4, "no call once clean")
			inform._time = real_time
			inform._firewall = { reconcile = function() end, deauth = function() end }
			inform._ucihelper = nil
		end
	},
	{
		name = "inform packet: a settled block is re-checked once a minute, or at once when a hostapd socket is replaced",
		fn = function()
			local n, now, socks = 0, 1000, "/var/run/hostapd/phy0-ap0=11"
			local real_time = inform._time
			inform._time = function() return now end
			inform._firewall = {reconcile = function() end, deauth = function() end,
				hostapd_sockets = function() return socks end,
				deny_sync = function() n = n + 1; return false end}
			inform._ucihelper = bss_mock()
			inform._deny_at, inform._deny_socks, inform._deny_settle = nil, nil, nil
			inform._deny_pending = false
			local st = sample_state({blocked_stas = {"00:00:5e:00:53:01"}})
			assert_true(inform._block_resync(st), "first look")
			for _, dt in ipairs({15, 30, 59}) do
				now = 1000 + dt
				assert_false(inform._block_resync(st), "settled: not at +" .. dt .. " s")
			end
			now = 1060
			assert_true(inform._block_resync(st), "DENY_INTERVAL later: again")
			assert_eq(n, 2, "two syncs in a minute of ticks")
			-- A hostapd restart, or a BSS torn down and rebuilt, threw the
			-- runtime list away; its control socket is a new one.
			now = 1075
			socks = "/var/run/hostapd/phy0-ap0=12"
			assert_true(inform._block_resync(st), "a replaced socket: at once")
			now = 1090
			assert_false(inform._block_resync(st), "and settled again after")
			now = 1000
			assert_true(inform._block_resync(st), "a clock stepped back: looked at, not skipped for an hour")
			assert_eq(n, 4, "no other syncs")
			inform._time = real_time
			inform._firewall = { reconcile = function() end, deauth = function() end }
			inform._ucihelper = nil
		end
	},
	{
		name = "inform packet: after openUF's own wifi reload the deny list is checked every tick for DENY_SETTLE",
		fn = function()
			-- `wifi reload` lands asynchronously and can reload a BSS in
			-- place, keeping its socket: a clean sync the tick after the push
			-- may have read the list before hostapd dropped it.
			local n, now = 0, 2000
			local real_time = inform._time
			inform._time = function() return now end
			inform._firewall = {reconcile = function() end, deauth = function() end,
				hostapd_sockets = function() return "s" end,
				deny_sync = function() n = n + 1; return false end}
			inform._ucihelper = bss_mock()
			inform._deny_at, inform._deny_socks, inform._deny_settle = nil, nil, nil
			inform._deny_pending = false
			local st = sample_state({blocked_stas = {"00:00:5e:00:53:01"}})
			assert_true(inform._block_resync(st), "first look")
			inform._deny_reloaded()
			for _, dt in ipairs({0, 15, 30, 59}) do
				now = 2000 + dt
				assert_true(inform._block_resync(st), "within the settle window: +" .. dt .. " s")
			end
			now = 2060
			assert_false(inform._block_resync(st), "window over, and the last sync was 1 s ago")
			now = 2119
			assert_true(inform._block_resync(st), "back to once a minute")
			inform._deny_reloaded()          -- settle until 2179
			now = 1000                       -- a clock stepped back 1119 s
			assert_true(inform._block_resync(st), "stepped back: one look")
			now = 1010
			assert_false(inform._block_resync(st), "but the window is not stretched over the step")
			inform._time = real_time
			inform._firewall = { reconcile = function() end, deauth = function() end }
			inform._ucihelper = nil
		end
	},
	{
		name = "inform packet: a WiFi push and a Forget open the deny-sync settle window",
		fn = function()
			local real_time = inform._time
			inform._time = function() return 5000 end
			inform._deny_settle = nil
			local orig = inform._usteer.set_enabled
			inform._usteer.set_enabled = function() end
			inform._ucihelper = {apply_config = function() end}
			local sys_cfg = "aaa.1.ssid=openuf-test\naaa.1.wpa=2\n"
				.. "wireless.1.ssid=openuf-test\nwireless.1.parent=radio0\n"
			inform.handle_response(('{"_type":"setparam","system_cfg":"%s"}'):format(sys_cfg),
				sample_state(), {net = {lan_cpueth = "eth0"}})
			assert_eq(inform._deny_settle, 5000 + inform.DENY_SETTLE, "the push ran wifi reload")
			inform._deny_settle = nil
			inform._ucihelper = {forget = function() end}
			inform._forget_controller()
			assert_eq(inform._deny_settle, 5000 + inform.DENY_SETTLE, "so did the Forget")
			inform._usteer.set_enabled = orig
			inform._deny_settle = nil
			inform._ucihelper = nil
			inform._time = real_time
		end
	},
	{
		name = "inform: each cycle collects the heartbeat's garbage before it waits",
		fn = function()
			local orig = {once = inform._loop_once, wait = inform._wait, gc = inform._collectgarbage}
			local seq = {}
			inform._loop_once = function() seq[#seq + 1] = "tick"; return 10 end
			inform._collectgarbage = function(opt) seq[#seq + 1] = "gc " .. tostring(opt) end
			inform._wait = function(_, _, w) seq[#seq + 1] = "wait " .. w end
			inform._cycle({}, nil, nil, {})
			inform._loop_once, inform._wait, inform._collectgarbage = orig.once, orig.wait, orig.gc
			assert_eq(table.concat(seq, ", "), "tick, gc collect, wait 10",
				"a full collection after every tick, before the wait")
			assert_true(inform._collectgarbage == collectgarbage, "the real collector by default")
		end
	},
	{
		name = "inform json: _fix_empty_arrays rewrites only the listed fields, in one pass",
		fn = function()
			local s = '{"vap_table":{},"x":{},"a":{"sta_table":{}},"name":"\\"scan_table\\":{}"}'
			assert_eq(inform._fix_empty_arrays(s),
				'{"vap_table":[],"x":{},"a":{"sta_table":[]},"name":"\\"scan_table\\":{}"}',
				"listed fields become [], others and escaped look-alikes stay")
			assert_eq(inform._fix_empty_arrays('{"a":1}'), '{"a":1}', "nothing to do: unchanged")
		end
	},
	{
		name = "inform: _populate_net_info does not trigger announce.lua's self-executing entry point outside test mode",
		fn = function()
			-- Regression test: _populate_net_info dofile()s announce.lua to
			-- reuse get_mac/get_ip. Outside of test mode, announce.lua's own
			-- bottom "script entry point" block would otherwise fire (it's
			-- only guarded by `if not OPENUF_TEST_MODE`), spawning an
			-- infinite broadcast loop nested inside the caller, or calling
			-- os.exit(1) on this test process if the broadcast send errors --
			-- either way this test would visibly hang or the whole suite
			-- would abort if the suppression regresses.
			local prev = OPENUF_TEST_MODE
			OPENUF_TEST_MODE = nil  -- simulate real (non-test) execution
			local st = {}
			local ok = pcall(inform._populate_net_info, st, nil)
			local restored = OPENUF_TEST_MODE
			OPENUF_TEST_MODE = prev
			assert_true(ok, "_populate_net_info did not error/exit with OPENUF_TEST_MODE unset")
			assert_true(restored == nil, "OPENUF_TEST_MODE restored to its prior (unset) value after the call")
		end
	},
	{
		name = "inform: _populate_net_info fills st.hostname from the real system hostname",
		fn = function()
			-- The doc comments always claimed mac/ip/hostname were populated
			-- here, but hostname never was -- so build_json's
			-- `st.hostname or "openUF"` fallback labeled every device
			-- "openUF" in the controller. Runs against the dev machine's real
			-- `hostname` binary (get_mac/get_ip harmlessly find nothing).
			local st = {}
			inform._populate_net_info(st, nil)
			assert_true(type(st.hostname) == "string" and st.hostname ~= "",
				"st.hostname populated with a nonempty string")
		end
	},
	{
		name = "inform packet: handle_response dumps raw JSON when debug_dump_file set",
		fn = function()
			local st = sample_state()
			local path = "/tmp/openuf_test_dump.log"
			os.remove(path)
			local cfg = { config = { debug_dump_file = path } }
			inform.handle_response('{"_type":"noop"}', st, cfg)
			local f = io.open(path, "r")
			assert_true(f ~= nil, "dump file was created")
			local contents = f:read("*a")
			f:close()
			os.remove(path)
			assert_true(contents:find('{"_type":"noop"}', 1, true) ~= nil,
				"dump file contains the raw response JSON")
		end
	},
	{
		name = "inform packet: handle_response does not dump when debug_dump_file unset",
		fn = function()
			local st = sample_state()
			local path = "/tmp/openuf_test_dump_unset.log"
			os.remove(path)
			inform.handle_response('{"_type":"noop"}', st, { config = {} })
			local f = io.open(path, "r")
			assert_true(f == nil, "no dump file created when flag is unset")
		end
	},
	{
		name = "inform packet: handle_response restarts the dump once it passes the cap",
		fn = function()
			local st = sample_state()
			local path = "/tmp/openuf_test_dump_cap.log"
			os.remove(path)
			local pre = io.open(path, "w")
			pre:write(string.rep("x", 5000) .. "\nOLDMARKER\n")
			pre:close()
			inform.handle_response('{"_type":"noop"}', st,
				{ config = { debug_dump_file = path, debug_dump_max_bytes = 1024 } })
			local f = io.open(path, "r")
			local contents = f:read("*a")
			f:close()
			os.remove(path)
			assert_true(contents:find("OLDMARKER", 1, true) == nil,
				"the oversized previous contents are gone")
			assert_true(contents:find("restarted", 1, true) ~= nil,
				"a restart marker records why the history vanished")
			assert_true(contents:find('{"_type":"noop"}', 1, true) ~= nil,
				"the response that triggered the restart is still recorded")
			assert_true(#contents < 1024,
				"the file is back under the cap, not merely appended to")
		end
	},
	{
		name = "inform packet: handle_response appends while the dump is under the cap",
		fn = function()
			local st = sample_state()
			local path = "/tmp/openuf_test_dump_under.log"
			os.remove(path)
			local pre = io.open(path, "w")
			pre:write("OLDMARKER\n")
			pre:close()
			inform.handle_response('{"_type":"noop"}', st,
				{ config = { debug_dump_file = path, debug_dump_max_bytes = 1024 } })
			local f = io.open(path, "r")
			local contents = f:read("*a")
			f:close()
			os.remove(path)
			assert_true(contents:find("OLDMARKER", 1, true) ~= nil,
				"history below the cap is preserved -- the cap is not an unconditional truncate")
			assert_true(contents:find('{"_type":"noop"}', 1, true) ~= nil,
				"the new response was appended after it")
		end
	},
	{
		name = "inform packet: debug_dump_max_bytes = 0 disables the cap",
		fn = function()
			local st = sample_state()
			local path = "/tmp/openuf_test_dump_nocap.log"
			os.remove(path)
			local pre = io.open(path, "w")
			pre:write(string.rep("x", 5000) .. "\nOLDMARKER\n")
			pre:close()
			inform.handle_response('{"_type":"noop"}', st,
				{ config = { debug_dump_file = path, debug_dump_max_bytes = 0 } })
			local f = io.open(path, "r")
			local contents = f:read("*a")
			f:close()
			os.remove(path)
			assert_true(contents:find("OLDMARKER", 1, true) ~= nil,
				"an explicit 0 keeps the unbounded behaviour")
		end
	},
	{
		name = "inform: http_post stops reading a response past http.MAX_RESPONSE",
		fn = function()
			-- An endless or huge response grew the read buffer until the AP
			-- ran out of memory. The count includes the final partial read.
			local http = require("unifi.http")
			local function run(chunks, max)
				local o_sock, o_max, o_hp = package.loaded.socket, http.MAX_RESPONSE, inform._http_post
				local reads, closed = 0, 0
				local tcp = {
					settimeout = function() end, connect = function() return 1 end,
					send = function() return 1 end, close = function() closed = closed + 1 end,
					receive = function()
						reads = reads + 1
						if reads > 1000 then return nil, "closed", "" end  -- stop the old code
						local c = chunks(reads)
						if c then return c end
						return nil, "closed", "TAIL"
					end,
				}
				package.loaded.socket = { tcp = function() return tcp end }
				http.MAX_RESPONSE, inform._http_post = max, nil
				local ok, resp, err = pcall(inform.http_post, "http://192.0.2.10:8080/inform", "body")
				package.loaded.socket, http.MAX_RESPONSE, inform._http_post = o_sock, o_max, o_hp
				assert_true(ok, tostring(resp))
				return resp, err, reads, closed
			end
			local resp, err, reads, closed = run(function() return string.rep("x", 4096) end, 16384)
			assert_nil(resp, "no body for an endless response")
			assert_true(tostring(err):find("over 16384 bytes", 1, true) ~= nil, "and says why: " .. tostring(err))
			assert_eq(reads, 5, "stopped at the read that crossed the bound")
			assert_eq(closed, 1, "and closed the socket once")

			-- A body that fits only without its final partial read is refused too.
			local head = "HTTP/1.0 200 OK\r\n\r\n"
			local function one(n) if n == 1 then return head .. string.rep("b", 10) end end
			resp, err = run(one, #head + 13)
			assert_nil(resp, "the partial tail counts toward the bound")
			resp, err = run(one, #head + 14)
			assert_eq(resp, string.rep("b", 10) .. "TAIL", "at the bound the body comes back whole")
		end
	},
	{
		name = "inform packet: parse_packet inflates a zlib-compressed response",
		fn = function()
			-- The in-tree pure-Lua inflater on the parse path. The fixture is a real zlib stream
			-- (tests/fixtures/zlib_response.bin) whose plaintext is asserted below.
			-- The mgmt_cfg newlines are JSON-escaped (\n), so the decompressed bytes
			-- contain literal backslash-n, written here as \\n.
			local expected = '{"_type":"setparam","mgmt_cfg":"mgmt_url=http://unifi:8080/inform\\n'
				.. 'use_aes_gcm=false\\ncfgversion=7\\n","note":"padding to ensure zlib actually '
				.. 'shrinks this payload below its original size aaaaaaaaaaaaaaaaaaaa"}'
			local ff = io.open("tests/fixtures/zlib_response.bin", "rb")
			assert_not_nil(ff, "fixture present")
			local compressed = ff:read("*a"); ff:close()

			local st = sample_state()
			-- Encrypt the compressed bytes exactly as a controller would, then frame.
			local iv = FIXED_IV
			local ct = crypto.aes_cbc_encrypt(st.authkey, iv, compressed)
			local FLAG_ENCRYPTED, FLAG_COMPRESSED = 0x01, 0x02
			local flags = FLAG_ENCRYPTED + FLAG_COMPRESSED
			local function u32(n)
				return string.char(math.floor(n/16777216)%256, math.floor(n/65536)%256,
					math.floor(n/256)%256, n%256)
			end
			local pkt = MAGIC .. u32(1) .. "\170\187\204\221\238\255"
				.. string.char(math.floor(flags/256), flags%256)
				.. iv .. u32(1) .. u32(#ct) .. ct
			local recovered = inform.parse_packet(pkt, st)
			assert_eq(recovered, expected, "compressed response inflated to original JSON")
		end
	},
	{
		name = "inform packet: parse_packet refuses a response without the encryption flag",
		fn = function()
			-- A controller encrypts its reply to an encrypted inform; a TNBU
			-- packet in clear would be anyone's setparam, authkey included.
			local st = sample_state()
			local body = '{"_type":"setparam","mgmt_cfg":"authkey=00000000000000000000000000000000\\n"}'
			local function u32(n)
				return string.char(math.floor(n/16777216)%256, math.floor(n/65536)%256,
					math.floor(n/256)%256, n%256)
			end
			local flags = 0
			local pkt = MAGIC .. u32(1) .. "\170\187\204\221\238\255"
				.. string.char(math.floor(flags/256), flags%256)
				.. FIXED_IV .. u32(1) .. u32(#body) .. body
			assert_error(function() inform.parse_packet(pkt, st) end, "a cleartext response is refused")
			-- The same body encrypted is accepted: the check is the flag, not the content.
			local ok_pkt = inform.build_packet(body, st)
			assert_eq(inform.parse_packet(ok_pkt, st), body, "the encrypted one parses")
		end
	},
	{
		name = "inform packet: parse_packet errors on snappy-compressed response",
		fn = function()
			-- Build a raw packet with FLAG_SNAPPY (0x04) set
			local FLAG_SNAPPY = 0x04
			local st = sample_state()
			local pkt = inform.build_packet('{"_type":"state"}', st)
			-- Patch byte 15-16 (flags, big-endian) to set FLAG_SNAPPY
			local flags_byte = string.byte(pkt, 15) * 256 + string.byte(pkt, 16)
			flags_byte = flags_byte + FLAG_SNAPPY
			local patched = pkt:sub(1, 14)
				.. string.char(math.floor(flags_byte / 256))
				.. string.char(flags_byte % 256)
				.. pkt:sub(17)
			assert_error(function()
				inform.parse_packet(patched, st)
			end, "snappy flag raises error")
		end
	},
	{
		name = "inform: _state_mtime forks nothing and returns nil for a missing file",
		fn = function()
			-- This runs on the first line of every heartbeat. It used to fork
			-- `stat -c %Y` and keep the file contents as a fallback; the fork
			-- bought strictly less than the fallback (mtime has one-second
			-- granularity) and on a board with no stat applet it could only
			-- ever fail. Nothing here may spawn a process.
			local orig, orig_read = inform._run_cmd, inform._read_file
			local forks = 0
			inform._run_cmd = function() forks = forks + 1; return "1700000000\n" end
			inform._read_file = function() return nil end
			local mtime = inform._state_mtime("/nonexistent")
			inform._run_cmd, inform._read_file = orig, orig_read
			assert_eq(forks, 0, "no process is spawned to poll the state file")
			assert_true(mtime == nil, "nil when the file cannot be read")
		end
	},
	{
		name = "inform: a changed identity MAC on an adopted device is reported loudly",
		fn = function()
			-- lan_cpueth's MAC is the device's identity. Moving it on an
			-- adopted device (a modelmap switch) makes the controller reject
			-- every inform with HTTP 400 while the old record goes Offline --
			-- with nothing on the device to explain it. Observed for real.
			local out = with_stderr(function()
				local warned = inform._warn_identity_change(
					"00:00:5e:00:53:1a",
					{adopted = true, mac = "00:00:5e:00:53:19"},
					{net = {lan_cpueth = "eth0"}})
				assert_true(warned, "warns")
			end)
			assert_contains(out, "IDENTITY MAC CHANGED", "names the problem")
			assert_contains(out, "00:00:5e:00:53:1a", "the MAC it was adopted as")
			assert_contains(out, "00:00:5e:00:53:19", "the MAC it now reports")
			assert_contains(out, "eth0", "and which setting decides it")
			assert_contains(out, "re-adopt", "says how to fix it")
		end
	},
	{
		name = "inform: no identity warning when unadopted, unchanged, or first run",
		fn = function()
			-- Not adopted yet: a MAC change is harmless, the controller has no
			-- record. Unchanged: nothing to say. First run: nothing persisted
			-- to compare against, which must not read as a change.
			local cfg = {net = {lan_cpueth = "eth0"}}
			local out = with_stderr(function()
				assert_false(inform._warn_identity_change("00:00:5e:00:53:01",
					{adopted = false, mac = "aa:bb:cc:dd:ee:02"}, cfg), "unadopted")
				assert_false(inform._warn_identity_change("00:00:5e:00:53:01",
					{adopted = true, mac = "00:00:5e:00:53:01"}, cfg), "unchanged")
				assert_false(inform._warn_identity_change(nil,
					{adopted = true, mac = "00:00:5e:00:53:01"}, cfg), "first run")
			end)
			assert_eq(out, "", "and stays silent in all three")
		end
	},
	{
		name = "inform: the state token tracks the file's contents",
		fn = function()
			-- Detecting an SSH set-adopt or a manual reset-inform hangs on
			-- this: a state file written since the last heartbeat must produce
			-- a different token. Contents, not mtime -- two writes inside one
			-- second are indistinguishable by mtime and not by this.
			local orig, orig_read = inform._run_cmd, inform._read_file
			inform._run_cmd = function() return "" end
			inform._read_file = function() return '{"adopted":false}' end
			local a = inform._state_mtime("/etc/openuf/state.json")
			inform._read_file = function() return '{"adopted":true}' end
			local b = inform._state_mtime("/etc/openuf/state.json")
			inform._run_cmd, inform._read_file = orig, orig_read
			assert_not_nil(a, "a token is produced")
			assert_true(a ~= b, "and it changes when the file changes")
		end
	},
	{
		name = "inform: _reload_if_changed reloads on a contents-only change",
		fn = function()
			-- The whole point of the fallback: with no stat, a changed file
			-- must still trigger the reload path.
			local orig, orig_read = inform._run_cmd, inform._read_file
			local orig_state = inform._state
			inform._run_cmd = function() return "" end
			inform._read_file = function() return '{"adopted":true}' end
			inform._state = {
				_state_file = "/etc/openuf/state.json",
				load = function() return {adopted = true, authkey = "new"} end,
			}
			local st = {adopted = false, authkey = "old"}
			local token = inform._reload_if_changed(st, nil, "an-older-token")
			inform._run_cmd, inform._read_file = orig, orig_read
			inform._state = orig_state
			assert_eq(st.adopted, true, "state reloaded from disk")
			assert_eq(st.authkey, "new", "including the rotated key")
			assert_eq(token, '{"adopted":true}', "token advanced to the new contents")
		end
	},
	{
		name = "inform: state.json is shared with the bootstrap group only when the account is configured",
		fn = function()
			local sm = inform._state
			local orig = sm.share_group
			inform._set_state_sharing({config = {bootstrap_adopt_user = "ubnt"}})
			local on = sm.share_group
			inform._set_state_sharing({config = {}})
			local off = sm.share_group
			inform._set_state_sharing(nil)
			local none = sm.share_group
			sm.share_group = orig
			assert_eq(on, "openuf", "openuf.init's group for the ubnt account")
			assert_nil(off, "no account: owner-only")
			assert_nil(none, "no cfg: owner-only")
		end
	},
	{
		name = "inform: _sync_bootstrap_account is a no-op without a configured user",
		fn = function()
			local calls = {}
			local orig = inform._run_cmd
			inform._run_cmd = function(cmd) calls[#calls + 1] = cmd; return "" end
			inform._sync_bootstrap_account(true, nil)
			inform._run_cmd = orig
			assert_eq(#calls, 0, "no shell-out without a configured user")
		end
	},
	{
		name = "inform: _sync_bootstrap_account locks the account when adopted",
		fn = function()
			local calls = {}
			local orig = inform._run_cmd
			inform._run_cmd = function(cmd) calls[#calls + 1] = cmd; return "" end
			inform._sync_bootstrap_account(true, "ubnt")
			inform._run_cmd = orig
			assert_eq(#calls, 1, "one command issued when the shadow file cannot be read")
			assert_contains(calls[1], "passwd -l", "lock command issued")
			assert_contains(calls[1], "ubnt", "targets ubnt")
		end
	},
	{
		name = "inform: _sync_bootstrap_account unlocks the account when not adopted",
		fn = function()
			local calls = {}
			local orig = inform._run_cmd
			inform._run_cmd = function(cmd) calls[#calls + 1] = cmd; return "" end
			inform._sync_bootstrap_account(false, "ubnt")
			inform._run_cmd = orig
			assert_eq(#calls, 1, "one command issued")
			assert_contains(calls[1], "passwd -u", "unlock command issued")
		end
	},
	{
		name = "inform: _sync_bootstrap_account skips passwd when the account is already in the wanted state",
		fn = function()
			-- BusyBox passwd logs "already locked" to auth.err on a repeat
			-- lock, and this runs on every config push.
			local shadow = "root:$1$abc:19000:0:99999:7:::\n"
				.. "ubnt:!$1$xyz:19000:0:99999:7:::\n"
				.. "guest:$1$def:19000:0:99999:7:::\n"
			local calls = {}
			local orig_run, orig_read = inform._run_cmd, inform._read_file
			inform._run_cmd = function(cmd) calls[#calls + 1] = cmd; return "" end
			inform._read_file = function(path)
				if path == inform.SHADOW_FILE then return shadow end
				return orig_read(path)
			end
			inform._sync_bootstrap_account(true, "ubnt")    -- locked, wants locked
			inform._sync_bootstrap_account(false, "guest")  -- unlocked, wants unlocked
			inform._sync_bootstrap_account(false, "ubnt")   -- locked, wants unlocked
			inform._sync_bootstrap_account(true, "guest")   -- unlocked, wants locked
			inform._sync_bootstrap_account(true, "nobody")  -- not in the file: act anyway
			inform._run_cmd, inform._read_file = orig_run, orig_read
			assert_eq(#calls, 5, "the forwarding hook runs on every call")
			assert_nil(calls[1]:find("passwd", 1, true), "no passwd -l on an already-locked account")
			assert_contains(calls[1], "ssh-forwarding.sh restore", "forwarding still restored")
			assert_nil(calls[2]:find("passwd", 1, true), "no passwd -u on an already-unlocked account")
			-- openuf.init creates the account unlocked and never runs the
			-- hook: skipping it here would leave forwarding on for ubnt/ubnt.
			assert_contains(calls[2], "ssh-forwarding.sh lock", "forwarding still locked")
			assert_contains(calls[3], "passwd -u 'ubnt'", "unlocks the locked account")
			assert_contains(calls[4], "passwd -l 'guest'", "locks the unlocked account")
			assert_contains(calls[5], "passwd -l 'nobody'", "an unknown user is acted on")
		end
	},
	{
		name = "inform: _reload_if_changed is a no-op when mtime is unchanged",
		fn = function()
			local orig_mtime = inform._state_mtime
			inform._state_mtime = function(path) return 42 end
			local st = sample_state({adopted = false})
			local last = inform._reload_if_changed(st, {config = {}}, 42)
			inform._state_mtime = orig_mtime
			assert_eq(last, 42, "mtime unchanged")
			assert_eq(st.mac, "aa:bb:cc:dd:ee:ff", "st left untouched")
		end
	},
	{
		name = "inform: _reload_if_changed reloads state and preserves mac/ip/hostname when mtime changes",
		fn = function()
			-- Write a real fixture to the redirected state file, distinct
			-- from sample_state()'s in-memory values, so a genuine
			-- state.load() picks it up -- exercises the real disk round-trip
			-- rather than mocking state.load itself. Must go through
			-- inform._state (not the test file's own `state` local) --
			-- dofile never caches, so those are separate module instances
			-- and only inform._state._state_file was redirected above.
			inform._state.save({
				authkey    = "11112222333344445555666677778888",
				adopted    = true,
				cfgversion = "abc123",
				inform_url = "http://controller/inform",
				use_gcm    = true,
				upgrade_requested_version = "",
				upgrade_requested_url     = "",
			})

			local orig_mtime = inform._state_mtime
			inform._state_mtime = function(path) return 100 end

			local calls = {}
			local orig_run = inform._run_cmd
			inform._run_cmd = function(cmd) calls[#calls + 1] = cmd; return "" end

			local st = sample_state({adopted = false})
			local last = inform._reload_if_changed(
				st, {config = {bootstrap_adopt_user = "ubnt"}}, 1)

			inform._state_mtime = orig_mtime
			inform._run_cmd = orig_run

			assert_eq(last, 100, "returns new mtime")
			assert_true(st.adopted, "adopted reloaded from disk")
			assert_eq(st.authkey, "11112222333344445555666677778888",
				"authkey reloaded from disk")
			assert_eq(st.cfgversion, "abc123", "cfgversion reloaded from disk")
			assert_eq(st.mac,      "aa:bb:cc:dd:ee:ff", "mac preserved across reload")
			assert_eq(st.ip,       "192.168.1.100",     "ip preserved across reload")
			assert_eq(st.hostname, "testap",            "hostname preserved across reload")
			assert_eq(#calls, 1, "bootstrap account synced")
			assert_contains(calls[1], "passwd -l",
				"locked since reloaded state is adopted")
		end
	},
	{
		name = "inform: a heartbeat that raises costs one cycle, not the daemon",
		fn = function()
			-- Regression test: the loop body called build_json, build_packet
			-- and handle_response unprotected. build_json shells out to a
			-- dozen tools and does arithmetic on their output -- one nil field
			-- once took the whole daemon down (`nil + noise`, from a radio
			-- with the minrssi flag set and no threshold) -- and procd turned
			-- that into a respawn every five seconds, reporting no statistics
			-- and logging nothing but a traceback.
			local orig = {
				build_json = inform.build_json, build_packet = inform.build_packet,
				http_post = inform.http_post, parse_packet = inform.parse_packet,
				handle_response = inform.handle_response,
				reload = inform._reload_if_changed, rrm = inform._rrm_tick,
				stderr = io.stderr,
			}
			local logged = {}
			io.stderr = {write = function(_, ...)
				for _, v in ipairs({...}) do logged[#logged + 1] = tostring(v) end
			end}
			inform._reload_if_changed = function(_, _, last) return last end
			inform._rrm_tick = function() return false end
			inform.build_packet = function() return "pkt" end
			inform.http_post = function() return "body" end
			inform.parse_packet = function() return '{"_type":"noop"}' end
			inform.handle_response = function() return false end

			local ctx = {interval = 10, backoff = 10}
			local st = {inform_url = "http://unifi:8080/inform"}

			inform.build_json = function() error("boom: a nil crept into a stat") end
			local wait = inform._tick(st, nil, nil, ctx)
			assert_eq(wait, 10, "a failed build_json waits one interval and comes back")

			inform.build_json = function() return "{}" end
			inform.handle_response = function() error("boom in dispatch") end
			assert_eq(inform._tick(st, nil, nil, ctx), 10,
				"a failed handle_response is survivable too")

			io.stderr = orig.stderr
			inform.build_json, inform.build_packet, inform.http_post,
				inform.parse_packet, inform.handle_response,
				inform._reload_if_changed, inform._rrm_tick =
				orig.build_json, orig.build_packet, orig.http_post,
				orig.parse_packet, orig.handle_response, orig.reload, orig.rrm

			local out = table.concat(logged)
			assert_true(out:find("build_json failed", 1, true) ~= nil,
				"and the log names the stage that failed")
			assert_true(out:find("handle_response failed", 1, true) ~= nil,
				"for each stage")
		end
	},
	{
		name = "inform: a POST failure backs off, and a config push re-informs at once",
		fn = function()
			local orig = {
				build_json = inform.build_json, build_packet = inform.build_packet,
				http_post = inform.http_post, parse_packet = inform.parse_packet,
				handle_response = inform.handle_response,
				reload = inform._reload_if_changed, rrm = inform._rrm_tick,
				stderr = io.stderr,
			}
			io.stderr = {write = function() end}
			inform._reload_if_changed = function(_, _, last) return last end
			inform._rrm_tick = function() return false end
			inform.build_json = function() return "{}" end
			inform.build_packet = function() return "pkt" end
			inform.parse_packet = function() return '{"_type":"setparam"}' end

			local ctx = {interval = 10, backoff = 10}
			local st = {inform_url = "http://unifi:8080/inform"}

			inform.http_post = function() return nil, "connection refused" end
			assert_eq(inform._tick(st, nil, nil, ctx), 20, "backoff doubles")
			assert_eq(inform._tick(st, nil, nil, ctx), 40, "and doubles again")
			assert_eq(inform._tick(st, nil, nil, ctx), 60, "capped at 60s")
			assert_eq(inform._tick(st, nil, nil, ctx), 60, "and stays there")

			inform.http_post = function() return "body" end
			inform.handle_response = function() return false end
			assert_eq(inform._tick(st, nil, nil, ctx), 10, "a success resets the backoff")

			-- A real AP re-informs immediately after applying a config push,
			-- rather than sitting out the rest of the interval.
			inform.handle_response = function() return true end
			assert_eq(inform._tick(st, nil, nil, ctx), 0, "an applied config informs again at once")

			io.stderr = orig.stderr
			inform.build_json, inform.build_packet, inform.http_post,
				inform.parse_packet, inform.handle_response,
				inform._reload_if_changed, inform._rrm_tick =
				orig.build_json, orig.build_packet, orig.http_post,
				orig.parse_packet, orig.handle_response, orig.reload, orig.rrm
		end
	},
	{
		name = "inform: each heartbeat runs Roaming Assistant after its payload, never after a failed build",
		fn = function()
			local orig = {
				build_json = inform.build_json, build_packet = inform.build_packet,
				http_post = inform.http_post, parse_packet = inform.parse_packet,
				handle_response = inform.handle_response,
				reload = inform._reload_if_changed, rrm = inform._rrm_tick,
				ra = inform._roamassist_tick, stderr = io.stderr,
			}
			io.stderr = {write = function() end}
			inform._reload_if_changed = function(_, _, last) return last end
			inform._rrm_tick = function() return false end
			inform.build_packet = function() return "pkt" end
			inform.http_post = function() return "body" end
			inform.parse_packet = function() return '{"_type":"noop"}' end
			inform.handle_response = function() return false end
			local passes, seen_cfg = 0, nil
			inform._roamassist_tick = function(c) passes = passes + 1; seen_cfg = c end

			local ctx = {interval = 10, backoff = 10}
			local st = {inform_url = "http://unifi:8080/inform"}
			local cfg = {config = {roam_assist_diff_db = 5}}
			inform.build_json = function() error("boom") end
			inform._tick(st, cfg, nil, ctx)
			local after_failure = passes
			inform.build_json = function() return "{}" end
			inform._tick(st, cfg, nil, ctx)

			io.stderr = orig.stderr
			inform.build_json, inform.build_packet, inform.http_post,
				inform.parse_packet, inform.handle_response,
				inform._reload_if_changed, inform._rrm_tick, inform._roamassist_tick =
				orig.build_json, orig.build_packet, orig.http_post,
				orig.parse_packet, orig.handle_response, orig.reload, orig.rrm, orig.ra
			assert_eq(after_failure, 0, "no pass on a heartbeat whose build failed")
			assert_eq(passes, 1, "one pass per built payload")
			assert_eq(seen_cfg, cfg, "with the options")
		end
	},
	{
		name = "inform: a missing UCI binding is announced, not silently survived",
		fn = function()
			-- libuci-lua is what require("uci") comes from; `lua` does not
			-- pull it in and install.sh did not list it. Every ucihelper call
			-- is pcall-wrapped (correctly), so without it the device adopts,
			-- reports ports and statistics and looks healthy while
			-- radio_table goes out EMPTY and no pushed WLAN is ever created.
			local orig_loaded, orig_require, orig_stderr =
				package.loaded["uci"], require, io.stderr
			local logged = {}
			io.stderr = {write = function(_, ...)
				for _, v in ipairs({...}) do logged[#logged + 1] = tostring(v) end
			end}

			package.loaded["uci"] = nil
			require = function(name)
				if name == "uci" then error("module 'uci' not found") end
				return orig_require(name)
			end
			local warned = inform._warn_missing_uci()
			assert_true(warned, "an unresolvable uci binding warns")
			local out = table.concat(logged)
			assert_true(out:find("libuci%-lua") ~= nil, "and names the package to install")
			assert_true(out:find("ZERO") ~= nil, "and says what actually breaks")

			-- Present: silent, whichever way it is present.
			logged = {}
			package.loaded["uci"] = {}
			assert_false(inform._warn_missing_uci(), "an already-loaded binding is fine")
			assert_eq(table.concat(logged), "", "and says nothing")

			require = orig_require
			package.loaded["uci"] = orig_loaded
			io.stderr = orig_stderr
		end
	},
	{
		name = "inform packet: a malformed IP Settings push is refused before it is recorded",
		fn = function()
			-- The order matters as much as the check. With the state record
			-- written first, a refused apply still left ip_mode=static and a
			-- bogus static_ip behind -- which the DHCP-revert logic then acts
			-- on, flushing the interface on the next "still DHCP" push.
			local st = sample_state()
			local orig_stderr = io.stderr
			io.stderr = {write = function() end}
			local resp = '{"_type":"setparam","system_cfg":"netconf.1.ip=172.19.0.50; reboot\\n'
				.. 'netconf.1.netmask=255.255.255.0\\nroute.1.gateway=172.19.0.1\\n"}'
			local cmds = with_addressing(function()
				inform.handle_response(resp, st, {net = {lan_cpueth = "eth0"}})
			end)
			io.stderr = orig_stderr

			assert_eq(#cmds, 0, "nothing is run")
			assert_nil(st.ip_mode, "and nothing is recorded either")
			assert_nil(st.static_ip, "no static address is left behind")
		end
	},
	{
		name = "inform packet: malformed MACs are dropped from the ACL and blocker lists",
		fn = function()
			-- Both lists end up inside a command line or a hostapd-parsed UCI
			-- list. The controller's UI cannot produce a malformed entry, but
			-- before adoption the inform channel is plain HTTP under the
			-- well-known key, so the parser is the boundary that has to hold.
			local orig_stderr = io.stderr
			io.stderr = {write = function() end}
			local _, vap_table = inform._parse_wifi_system_cfg(table.concat({
				"aaa.1.ssid=corp", "aaa.1.wpa=2",
				"wireless.1.ssid=corp", "wireless.1.parent=radio0",
				"wireless.1.devname=ath0",
				"wireless.1.bcfilt.status=enabled",
				"wireless.1.bcfilt.1.mac=02:11:22:33:44:55",
				"wireless.1.bcfilt.1.status=enabled",
				"wireless.1.bcfilt.2.mac=02:11:22:33:44:66 }; touch /tmp/pwned; echo '{ 1",
				"wireless.1.bcfilt.2.status=enabled",
				"macacl.status=enabled",
				"macacl.1.devname=ath0", "macacl.1.status=enabled",
				"macacl.1.acl.status=enabled", "macacl.1.acl.policy=allow",
				"macacl.1.acl.1.mac=02:11:22:33:44:55", "macacl.1.acl.1.status=enabled",
				"macacl.1.acl.2.mac=not-a-mac", "macacl.1.acl.2.status=enabled",
			}, "\n") .. "\n")
			io.stderr = orig_stderr

			local vap = vap_table[1]
			assert_eq(#vap.bcfilt_macs, 1, "only the well-formed blocker MAC survives")
			assert_eq(vap.bcfilt_macs[1], "02:11:22:33:44:55", "and it is the right one")
			assert_eq(vap.mac_filter_policy, "allow", "the ACL is still parsed")
			assert_eq(#vap.mac_filter_list, 1, "with only the well-formed entry")
			assert_eq(vap.mac_filter_list[1], "02:11:22:33:44:55", "and it is the right one")
		end
	},
	{
		-- A3: turning rrm_enrichment off returns before collector_ensure AND
		-- before harvest, so a collector started while it was on kept
		-- appending to /tmp/openuf-rrm.jsonl with nothing left to drain it.
		-- The child is detached and reparented to init, so nothing else was
		-- going to clean it up either.
		name = "inform: _rrm_tick stops an orphaned collector once enrichment is switched off",
		fn = function()
			local orig_rrm, orig_time = inform._rrmscan, inform._time
			local stopped, ensured = 0, 0
			inform._rrmscan = {
				collector_running = function() return true end,
				collector_stop    = function() stopped = stopped + 1 end,
				collector_ensure  = function() ensured = ensured + 1 end,
				harvest           = function() return {}, {} end,
				hostapd_objects   = function() return {} end,
			}
			local clock = 1000
			inform._time = function() return clock end
			inform._rrm_collector_next = 0

			local cfg = {config = {rrm_enrichment = false}}
			assert_false(inform._rrm_tick(cfg), "still reports disabled")
			assert_eq(stopped, 1, "the stale collector is killed")
			assert_eq(ensured, 0, "and nothing is started in its place")

			-- Rate-limited on the collector's own liveness clock: this is a
			-- pgrep, and there is nothing to catch between checks.
			inform._rrm_tick(cfg)
			inform._rrm_tick(cfg)
			assert_eq(stopped, 1, "not re-run on every tick")
			clock = clock + inform.RRM_COLLECTOR_CHECK_INTERVAL
			inform._rrm_tick(cfg)
			assert_eq(stopped, 2, "checked again once the interval has passed")

			-- Nothing running is the steady state once it has been cleaned up,
			-- and must not turn into a pkill every interval forever.
			inform._rrmscan.collector_running = function() return false end
			clock = clock + inform.RRM_COLLECTOR_CHECK_INTERVAL
			inform._rrm_tick(cfg)
			assert_eq(stopped, 2, "no kill when there is no collector to kill")

			inform._rrmscan, inform._time = orig_rrm, orig_time
			inform._rrm_collector_next = 0
		end
	},
	{
		name = "inform: with enrichment off and no collector, the pgrep is asked once, not every interval",
		fn = function()
			local orig_rrm, orig_time = inform._rrmscan, inform._time
			local asked, monitors, ensured = 0, 0, 0
			inform._rrmscan = {
				collector_running = function() asked = asked + 1; return false end,
				collector_stop    = function() end,
				monitors_stop     = function() monitors = monitors + 1 end,
				collector_ensure  = function() ensured = ensured + 1 end,
				monitors_ensure   = function() end,
				harvest           = function() return {}, {} end,
				hostapd_objects   = function() return {} end,
			}
			local clock = 1000
			inform._time = function() return clock end
			inform._rrm_collector_next, inform._rrm_collector_reaped = 0, false
			local off, on = {config = {rrm_enrichment = false}}, {config = {rrm_enrichment = true}}
			for _ = 1, 5 do
				inform._rrm_tick(off)
				clock = clock + inform.RRM_COLLECTOR_CHECK_INTERVAL
			end
			assert_eq(asked, 1, "one pgrep in five intervals")
			assert_eq(monitors, 1, "and one monitor sweep")

			inform._rrm_tick(on)
			assert_eq(ensured, 1, "turning enrichment on starts a collector")
			clock = clock + inform.RRM_COLLECTOR_CHECK_INTERVAL
			inform._rrm_tick(off)
			assert_eq(asked, 2, "and turning it off asks again, since one may now exist")

			inform._rrmscan, inform._time = orig_rrm, orig_time
			inform._rrm_collector_next, inform._rrm_collector_reaped = 0, false
		end
	},
	{
		name = "inform: a 2.4 GHz-only station is asked for its own operating class",
		fn = function()
			-- Every station used to be asked for class 115 (5 GHz U-NII-1).
			-- Dual-band clients ignore the band restriction and answer for
			-- 2.4 GHz too, but a 2.4 GHz-only station answers a 5 GHz class
			-- with report mode 0x02, "incapable", and an all-zero BSSID --
			-- nothing usable. Class 81 is 2.4 GHz, channels 1-13.
			local orig_rrm, orig_sysinfo = inform._rrmscan, inform._sysinfo
			local asked = {}
			inform._rrmscan = {
				collector_ensure = function() end,
				harvest          = function() return {}, {} end,
				hostapd_objects  = function() return {"hostapd.wlan0", "hostapd.wlan1"} end,
				capable_stations = function(ifname)
					return {ifname == "wlan0" and "00:00:5e:00:53:01" or "aa:bb:cc:dd:ee:02"}
				end,
				request = function(ifname, sta, opts)
					asked[#asked + 1] = {ifname = ifname, sta = sta, op = opts and opts.op_class}
				end,
			}
			inform._sysinfo = setmetatable({
				radio_caps = function(ifname)
					return {channel = (ifname == "wlan0") and 6 or 36}
				end,
			}, {__index = orig_sysinfo})

			local cfg = {config = {rrm_enrichment = true, rrm_request_interval = 0}}
			inform._rrm_asked = {}
			inform._rrm_next_request = 0
			inform._rrm_rr = 0
			inform._rrm_tick(cfg)
			inform._rrm_tick(cfg)

			inform._rrmscan, inform._sysinfo = orig_rrm, orig_sysinfo
			inform._rrm_asked = {}

			assert_eq(#asked, 2, "one station asked per tick, round-robin")
			local by_if = {}
			for _, a in ipairs(asked) do by_if[a.ifname] = a.op end
			assert_eq(by_if["wlan0"], 81, "the station on a 2.4 GHz BSS gets class 81")
			assert_eq(by_if["wlan1"], 115, "the one on 5 GHz still gets 115")
		end
	},
	{
		name = "inform: a table-only station is asked for its cache, in table mode",
		fn = function()
			local orig_rrm = inform._rrmscan
			local asked = {}
			inform._rrmscan = {
				collector_ensure = function() end,
				harvest          = function() return {}, {} end,
				hostapd_objects  = function() return {"hostapd.wlan1"} end,
				capable_stations = function()
					return {"aa:bb:cc:dd:ee:03"}, {["aa:bb:cc:dd:ee:03"] = 2}
				end,
				request = function(ifname, sta, opts) asked[#asked + 1] = opts end,
			}
			local cfg = {config = {rrm_enrichment = true, rrm_request_interval = 0}}
			inform._rrm_asked, inform._rrm_next_request, inform._rrm_rr = {}, 0, 0
			inform._rrm_tick(cfg)
			inform._rrmscan = orig_rrm
			inform._rrm_asked = {}
			assert_eq(#asked, 1, "asked")
			assert_eq(asked[1].mode, 2, "table mode")
			assert_eq(asked[1].op_class, 0, "op_class 0, the form answered live")
			assert_eq(asked[1].channel, 0, "channel 0")
			assert_eq(asked[1].duration, 0, "no measurement duration")
		end
	},
	{
		name = "inform: a station that never answers is benched, and un-benched by a report",
		fn = function()
			-- Asking a station that only ever acknowledges costs it an ack
			-- every interval, forever, and yields nothing.
			local orig_rrm, orig_sysinfo, orig_stderr =
				inform._rrmscan, inform._sysinfo, io.stderr
			io.stderr = {write = function() end}
			local asked, reporters = 0, {}
			inform._rrmscan = {
				collector_ensure = function() end,
				harvest          = function() return {}, reporters end,
				hostapd_objects  = function() return {"hostapd.wlan0"} end,
				capable_stations = function() return {"00:00:5e:00:53:01"} end,
				request          = function() asked = asked + 1 end,
			}
			inform._sysinfo = setmetatable({
				radio_caps = function() return {channel = 36} end,
			}, {__index = orig_sysinfo})

			local cfg = {config = {rrm_enrichment = true, rrm_request_interval = 0}}
			inform._rrm_asked = {}
			inform._rrm_next_request = 0
			inform._rrm_rr = 0

			for _ = 1, 5 do inform._rrm_tick(cfg) end
			assert_eq(asked, inform.RRM_MAX_UNANSWERED,
				"asked twice, then left alone however many ticks go by")

			-- An answer -- any answer -- puts it straight back in rotation.
			reporters = {["00:00:5e:00:53:01"] = true}
			inform._rrm_tick(cfg)
			assert_eq(asked, inform.RRM_MAX_UNANSWERED + 1, "a report clears the count")

			inform._rrmscan, inform._sysinfo, io.stderr = orig_rrm, orig_sysinfo, orig_stderr
			inform._rrm_asked = {}
		end
	},
	{
		name = "inform: a build_json that throws still closes the ucihelper lookup pass",
		fn = function()
			-- build_json opens a pass and closes it on its normal return. An
			-- error skips that close, and a stale pass would then hand
			-- handle_response's own lookups the interface names read before
			-- `wifi reload` rebuilt them.
			local orig = {
				build_json = inform.build_json, uci = inform._ucihelper,
				reload = inform._reload_if_changed, rrm = inform._rrm_tick,
				stderr = io.stderr,
			}
			io.stderr = {write = function() end}
			inform._reload_if_changed = function(_, _, last) return last end
			inform._rrm_tick = function() return false end
			local open_passes = 0
			inform._ucihelper = {
				begin_pass = function() open_passes = open_passes + 1 end,
				end_pass   = function() open_passes = open_passes - 1 end,
			}
			inform.build_json = function()
				inform._ucihelper.begin_pass()
				error("boom halfway through the payload")
			end
			inform._tick({inform_url = "http://unifi:8080/inform"}, nil, nil,
				{interval = 10, backoff = 10})

			inform.build_json, inform._ucihelper, inform._reload_if_changed,
				inform._rrm_tick, io.stderr =
				orig.build_json, orig.uci, orig.reload, orig.rrm, orig.stderr
			assert_eq(open_passes, 0, "the pass is closed even on the error path")
		end
	},
	{
		name = "inform: the RRM collector is checked once a minute, not every heartbeat",
		fn = function()
			-- collector_ensure forks `pgrep -f` to ask whether the background
			-- `ubus subscribe` child is alive. That ran on every 10-second
			-- heartbeat, but the subscription only dies when one of the
			-- hostapd objects it named goes away -- a config push, not a
			-- ten-second event.
			local orig = {rrm = inform._rrmscan, time = inform._time}
			local clock, checks = 4000, 0
			inform._time = function() return clock end
			inform._rrm_collector_next = 0
			inform._rrmscan = {
				collector_ensure = function() checks = checks + 1 end,
				harvest = function() return {}, {} end,
				_now = function() return clock end,
			}
			local cfg = {config = {rrm_enrichment = true}}

			inform._rrm_tick(cfg)
			clock = clock + 10; inform._rrm_tick(cfg)
			clock = clock + 10; inform._rrm_tick(cfg)
			assert_eq(checks, 1, "one liveness check, not one per heartbeat")

			clock = clock + inform.RRM_COLLECTOR_CHECK_INTERVAL
			inform._rrm_tick(cfg)
			assert_eq(checks, 2, "and another once the interval is up")

			inform._rrmscan, inform._time = orig.rrm, orig.time
			inform._rrm_collector_next = 0
		end
	},
	{
		name = "inform: a bodiless 802.11k copy keeps what the beacon body proved",
		fn = function()
			-- hostapd sends each report on its control socket (with the body)
			-- and then over ubus (without). Landing in a later drain, the ubus
			-- copy replaced the named record: live, every row of one office
			-- report reached the controller unnamed, at 20 MHz on channel 42.
			local orig = {rrm = inform._rrmscan, time = inform._time,
				nxt = inform._rrm_next_request, cache = inform._rrm_cache}
			local clock = 5000
			inform._time = function() return clock end
			inform._rrm_collector_next = math.huge
			inform._rrm_next_request = math.huge
			inform._rrm_cache = {}
			local batch
			inform._rrmscan = {harvest = function() return batch, {} end}
			local cfg = {config = {rrm_enrichment = true}}

			batch = {{bssid = "00:00:5e:00:53:01", band = "na", channel = 48, bw = 80,
				essid = "Neighbour", security = "wpa2", signal = -70, seen_at = clock, body = true}}
			inform._rrm_tick(cfg)
			clock = clock + 10
			batch = {{bssid = "00:00:5e:00:53:01", band = "na", channel = 42,
				signal = -71, seen_at = clock}}
			inform._rrm_tick(cfg)
			local n = inform._rrm_neighbours[1]
			assert_eq(n.essid, "Neighbour", "name kept")
			assert_eq(n.security, "wpa2", "security kept")
			assert_eq(n.bw, 80, "width kept")
			assert_eq(n.channel, 48, "primary kept, not the centre channel")
			assert_eq(n.signal, -71, "the fresher level is taken")
			assert_eq(n.seen_at, clock, "and so is the fresher time")

			-- With nothing proven before, a bodiless record stands as it is.
			inform._rrm_cache = {}
			batch = {{bssid = "00:00:5e:00:53:01", band = "na", channel = 42,
				signal = -71, seen_at = clock}}
			inform._rrm_tick(cfg)
			assert_nil(inform._rrm_neighbours[1].essid, "no body, no name")
			assert_eq(inform._rrm_neighbours[1].channel, 42, "fixed-field channel")

			inform._rrmscan, inform._time = orig.rrm, orig.time
			inform._rrm_next_request, inform._rrm_cache = orig.nxt, orig.cache
			inform._rrm_collector_next = 0
		end
	},
	{
		name = "inform: a config push re-arms the RRM collector check immediately",
		fn = function()
			-- `wifi reload` takes every hostapd object the collector subscribed
			-- to away with it and kills the subscription. That is the one
			-- moment the check must not wait out its interval -- otherwise
			-- 802.11k enrichment is dead for up to a minute after every push,
			-- which is exactly when the neighbourhood is worth re-reading.
			local orig = {
				rrm = inform._rrmscan, time = inform._time,
				build = inform.build_json, packet = inform.build_packet,
				post = inform.http_post, parse = inform.parse_packet,
				handle = inform.handle_response, reload = inform._reload_if_changed,
			}
			local clock, checks = 4000, 0
			inform._time = function() return clock end
			inform._reload_if_changed = function(_, _, last) return last end
			inform._rrmscan = {
				collector_ensure = function() checks = checks + 1 end,
				harvest = function() return {}, {} end,
				_now = function() return clock end,
			}
			inform.build_json    = function() return "{}" end
			inform.build_packet  = function() return "pkt" end
			inform.http_post     = function() return "body" end
			inform.parse_packet  = function() return "{}" end
			inform.handle_response = function() return true end   -- config applied
			inform._rrm_collector_next = 0
			local cfg = {config = {rrm_enrichment = true}}
			local ctx = {interval = 10, backoff = 10}

			assert_eq(inform._tick({inform_url = "u"}, cfg, nil, ctx), 0,
				"a config was applied, so the AP re-informs at once")
			assert_eq(checks, 1, "the first heartbeat checked")
			-- Well inside the interval, so without the re-arm this would not.
			clock = clock + 10
			inform._tick({inform_url = "u"}, cfg, nil, ctx)
			assert_eq(checks, 2, "and the push re-armed the check straight away")

			inform._rrmscan, inform._time = orig.rrm, orig.time
			inform.build_json, inform.build_packet = orig.build, orig.packet
			inform.http_post, inform.parse_packet = orig.post, orig.parse
			inform.handle_response, inform._reload_if_changed = orig.handle, orig.reload
			inform._rrm_collector_next = 0
		end
	},
	{
		name = "inform: a build_json that throws still closes the sysinfo lookup pass",
		fn = function()
			-- The sysinfo pass memoizes /proc/net/arp, /tmp/dhcp.leases and the
			-- bucketed switch ARL for the length of one payload. Leaving it
			-- open past an error would feed the NEXT heartbeat this one's
			-- wired-host data -- clients that have since moved socket or
			-- changed address, reported where they used to be.
			local orig = {
				build_json = inform.build_json, sysinfo = inform._sysinfo,
				reload = inform._reload_if_changed, rrm = inform._rrm_tick,
				stderr = io.stderr,
			}
			io.stderr = {write = function() end}
			inform._reload_if_changed = function(_, _, last) return last end
			inform._rrm_tick = function() return false end
			local open_passes = 0
			inform._sysinfo = {
				begin_pass = function() open_passes = open_passes + 1 end,
				end_pass   = function() open_passes = open_passes - 1 end,
			}
			inform.build_json = function()
				inform._sysinfo.begin_pass()
				error("boom halfway through the payload")
			end
			inform._tick({inform_url = "http://unifi:8080/inform"}, nil, nil,
				{interval = 10, backoff = 10})

			inform.build_json, inform._sysinfo, inform._reload_if_changed,
				inform._rrm_tick, io.stderr =
				orig.build_json, orig.sysinfo, orig.reload, orig.rrm, orig.stderr
			assert_eq(open_passes, 0, "the pass is closed even on the error path")
		end
	},
	{
		name = "inform: a streak of HTTP 400s names its likely cause once",
		fn = function()
			-- When lan_cpueth changes under an adopted device, every inform
			-- afterwards arrives under a MAC the controller has no adoption
			-- for -- rejected 400 while the old record goes Offline. Nothing
			-- about that is visible from the device: the daemon is healthy,
			-- the radios are up, and the log fills with anonymous 400s.
			local orig_stderr = io.stderr
			local logged = {}
			io.stderr = {write = function(_, ...)
				for _, v in ipairs({...}) do logged[#logged + 1] = tostring(v) end
			end}
			local st = {adopted = true, mac = "aa:bb:cc:dd:ee:ff"}
			local cfg = {net = {lan_cpueth = "wan"}}
			inform._warned_400 = false

			assert_true(inform._warn_http_400("HTTP 400", st, cfg), "the first 400 warns")
			assert_false(inform._warn_http_400("HTTP 400", st, cfg), "the rest of the streak is quiet")
			local out = table.concat(logged)
			assert_true(out:find("lan_cpueth", 1, true) ~= nil, "and it names the likely cause")
			assert_true(out:find("aa:bb:cc:dd:ee:ff", 1, true) ~= nil, "and the MAC it informs as")

			-- Not every failure, and not on an unadopted device: before
			-- adoption a 400 means something else entirely.
			inform._warned_400 = false
			assert_false(inform._warn_http_400("connection refused", st, cfg),
				"a transport failure is not this")
			assert_false(inform._warn_http_400("HTTP 500", st, cfg), "nor is any other status")
			assert_false(inform._warn_http_400("HTTP 400", {adopted = false}, cfg),
				"and an unadopted device has other reasons to be refused")

			io.stderr = orig_stderr
			inform._warned_400 = false
		end
	},
	{
		name = "inform: a pending device's HTTP 404 keeps the normal cadence",
		fn = function()
			local orig = {
				build_json = inform.build_json, build_packet = inform.build_packet,
				http_post = inform.http_post, reload = inform._reload_if_changed,
				rrm = inform._rrm_tick, stderr = io.stderr,
			}
			io.stderr = {write = function() end}
			inform._reload_if_changed = function(_, _, last) return last end
			inform._rrm_tick = function() return false end
			inform.build_json = function() return "{}" end
			inform.build_packet = function() return "pkt" end
			inform.http_post = function() return nil, "HTTP 404" end
			local ctx = {interval = 10, backoff = 10}
			local st = {adopted = false, inform_url = "http://192.0.2.1:8080/inform"}
			assert_eq(inform._tick(st, nil, nil, ctx), 10, "no backoff while pending")
			assert_eq(inform._tick(st, nil, nil, ctx), 10, "still the normal interval")
			st.adopted = true
			assert_eq(inform._tick(st, nil, nil, ctx), 20, "an ADOPTED device's 404 is a real failure")
			io.stderr = orig.stderr
			inform.build_json, inform.build_packet, inform.http_post,
				inform._reload_if_changed, inform._rrm_tick =
				orig.build_json, orig.build_packet, orig.http_post, orig.reload, orig.rrm
		end
	},
	{
		name = "inform: a noop's interval and immediate flag drive the next wait",
		fn = function()
			local orig = {
				build_json = inform.build_json, build_packet = inform.build_packet,
				http_post = inform.http_post, parse_packet = inform.parse_packet,
				reload = inform._reload_if_changed, rrm = inform._rrm_tick,
			}
			inform._reload_if_changed = function(_, _, last) return last end
			inform._rrm_tick = function() return false end
			inform.build_json = function() return "{}" end
			inform.build_packet = function() return "pkt" end
			inform.http_post = function() return "body" end
			local ctx = {interval = 10, backoff = 10}
			local st = sample_state({adopted = true})
			inform.parse_packet = function() return '{"_type":"noop","interval":17}' end
			local normal = inform._tick(st, {}, nil, ctx)
			inform.parse_packet = function() return '{"_type":"noop","interval":9999}' end
			local absurd = inform._tick(st, {}, nil, ctx)
			inform.parse_packet = function() return '{"_type":"noop","interval":10,"immediate":true}' end
			local now = inform._tick(st, {}, nil, ctx)
			inform.build_json, inform.build_packet, inform.http_post, inform.parse_packet,
				inform._reload_if_changed, inform._rrm_tick =
				orig.build_json, orig.build_packet, orig.http_post, orig.parse_packet,
				orig.reload, orig.rrm
			inform._next_interval = nil
			assert_eq(normal, 17, "the controller's interval")
			assert_eq(absurd, 300, "an absurd interval is clamped, not ignored")
			assert_eq(now, 0, "immediate means now")
		end
	},
	{
		name = "wire: interval clamps the controller's noop interval",
		fn = function()
			local wire = dofile("src/unifi/wire.lua")
			assert_eq(wire.interval(10), 10, "a normal value passes through")
			assert_eq(wire.interval("30"), 30, "a numeric string is accepted")
			assert_eq(wire.interval(12.7), 12, "fractions are floored")
			assert_eq(wire.interval(0), wire.INTERVAL_MIN, "too fast is clamped up")
			assert_eq(wire.interval(-4), wire.INTERVAL_MIN, "negative too")
			assert_eq(wire.interval(86400), wire.INTERVAL_MAX, "too slow is clamped down")
			assert_eq(wire.interval(math.huge), wire.INTERVAL_MAX, "infinity too")
			assert_eq(wire.interval(nil), nil, "absent means default")
			assert_eq(wire.interval("soon"), nil, "garbage means default")
			assert_eq(wire.interval(0/0), nil, "NaN means default")
		end
	},
	{
		name = "inform: handle_response records a noop's interval, and a noop without one resets it",
		fn = function()
			local wire = dofile("src/unifi/wire.lua")
			inform._next_interval = nil
			inform.handle_response('{"_type":"noop","interval":30}', sample_state(), {config = {}})
			local adopted = inform._next_interval
			inform.handle_response('{"_type":"noop","interval":1}', sample_state(), {config = {}})
			local clamped = inform._next_interval
			inform.handle_response('{"_type":"noop"}', sample_state(), {config = {}})
			local none = inform._next_interval
			inform._next_interval = nil
			assert_eq(adopted, 30, "interval adopted")
			assert_eq(clamped, wire.INTERVAL_MIN, "and clamped")
			assert_eq(none, nil, "a noop without one goes back to the default")
		end
	},
	{
		name = "inform: _tick waits the controller's interval, and backoff never polls faster",
		fn = function()
			local orig = {
				build_json = inform.build_json, build_packet = inform.build_packet,
				http_post = inform.http_post, parse_packet = inform.parse_packet,
				handle_response = inform.handle_response,
				reload = inform._reload_if_changed, rrm = inform._rrm_tick,
				stderr = io.stderr,
			}
			io.stderr = {write = function() end}
			inform._reload_if_changed = function(_, _, last) return last end
			inform._rrm_tick = function() return false end
			inform.build_json = function() return "{}" end
			inform.build_packet = function() return "pkt" end
			inform.parse_packet = function() return '{"_type":"noop"}' end
			inform.http_post = function() return "body" end

			local ctx = {interval = 10, backoff = 10}
			local st = {inform_url = "http://unifi:8080/inform"}

			inform.handle_response = function() inform._next_interval = 90; return false end
			local wait_slow = inform._tick(st, nil, nil, ctx)

			inform.http_post = function() return nil, "connection refused" end
			local fail1 = inform._tick(st, nil, nil, ctx)
			local fail2 = inform._tick(st, nil, nil, ctx)

			inform.http_post = function() return "body" end
			inform.handle_response = function() inform._next_interval = nil; return false end
			local wait_default = inform._tick(st, nil, nil, ctx)

			inform.http_post = function() return nil, "connection refused" end
			local fail3 = inform._tick(st, nil, nil, ctx)

			-- A controller answering 404 to an unadopted device is not pacing
			-- it: whatever an earlier one asked for no longer applies.
			inform.http_post = function() return "body" end
			inform.handle_response = function() inform._next_interval = 90; return false end
			inform._tick(st, nil, nil, ctx)
			inform.http_post = function() return nil, "HTTP 404" end
			local pending = inform._tick(st, nil, nil, ctx)

			io.stderr = orig.stderr
			inform._next_interval = nil
			inform._logged_pending = false
			inform.build_json, inform.build_packet, inform.http_post,
				inform.parse_packet, inform.handle_response,
				inform._reload_if_changed, inform._rrm_tick =
				orig.build_json, orig.build_packet, orig.http_post,
				orig.parse_packet, orig.handle_response, orig.reload, orig.rrm

			assert_eq(wait_slow, 90, "the controller's interval is what the loop waits")
			assert_eq(fail1, 90, "a failure at a 90 s cadence is capped at 90, not 60")
			assert_eq(fail2, 90, "and stays there")
			assert_eq(wait_default, 10, "a noop without an interval goes back to the device's own")
			assert_eq(fail3, 20, "and backoff doubles from that again")
			assert_eq(pending, 10, "a pending device's 404 keeps the device's own cadence")
		end
	},
	{
		name = "inform: setparam blocked_sta is the authoritative block list",
		fn = function()
			local reconciled, kicked = nil, {}
			local orig_fw, orig_uci = inform._firewall, inform._ucihelper
			inform._firewall = {reconcile = function(l) reconciled = l end}
			inform._ucihelper = setmetatable({disconnect_station = function(m) kicked[#kicked + 1] = m end},
				{__index = orig_uci})
			local st = sample_state({adopted = true, blocked_stas = {"aa:aa:aa:aa:aa:01"}})
			inform.handle_response('{"_type":"setparam","blocked_sta":"AA:AA:AA:AA:AA:02\\naa:aa:aa:aa:aa:01\\nnot-a-mac"}', st, {})
			assert_eq(#st.blocked_stas, 2, "two valid MACs")
			assert_eq(st.blocked_stas[2], "aa:aa:aa:aa:aa:02", "lower-cased, sorted")
			assert_true(reconciled ~= nil, "nft reconciled")
			assert_eq(#kicked, 1, "only the newly blocked client is disconnected")
			reconciled = nil
			inform.handle_response('{"_type":"setparam","blocked_sta":""}', st, {})
			assert_eq(#st.blocked_stas, 0, "an empty list unblocks everyone")
			reconciled = nil
			inform.handle_response('{"_type":"setparam","mgmt_cfg":"cfgversion=x\\n"}', st, {})
			assert_nil(reconciled, "absent blocked_sta changes nothing")
			inform._firewall, inform._ucihelper = orig_fw, orig_uci
		end
	},
	{
		name = "inform: kick-sta disconnects the client without blocking it",
		fn = function()
			local kicked = {}
			local orig_uci = inform._ucihelper
			inform._ucihelper = setmetatable({disconnect_station = function(m) kicked[#kicked + 1] = m end},
				{__index = orig_uci})
			local st = sample_state({adopted = true})
			inform.handle_response('{"_type":"cmd","cmd":"kick-sta","mac":"AA:BB:CC:00:11:22"}', st, {})
			assert_eq(kicked[1], "aa:bb:cc:00:11:22", "disconnected")
			assert_true(st.blocked_stas == nil or #st.blocked_stas == 0, "not blocked")
			inform.handle_response('{"_type":"cmd","cmd":"kick-sta","mac":"; reboot"}', st, {})
			assert_eq(#kicked, 1, "a malformed MAC never reaches a command line")
			inform._ucihelper = orig_uci
		end
	},
	{
		name = "inform packet: authorize-guest / unauthorize-guest drive the guest ledger",
		fn = function()
			local st = sample_state({adopted = true})
			local saved = 0
			local save = inform._state.save
			inform._state.save = function() saved = saved + 1 end
			local ok, err = pcall(function()
				local r = inform.handle_response(
					'{"_type":"cmd","cmd":"authorize-guest","mac":"00:00:5E:00:53:01"}', st, {})
				assert_true(r, "re-inform so the controller sees authorized at once")
				assert_not_nil(st.guest_authorized["00:00:5e:00:53:01"], "recorded, lowercased")
				assert_eq(saved, 1, "persisted")
				inform.handle_response('{"_type":"cmd","cmd":"authorize-guest","mac":"x;reboot"}', st, {})
				inform.handle_response('{"_type":"cmd","cmd":"authorize-guest"}', st, {})
				local n = 0
				for _ in pairs(st.guest_authorized) do n = n + 1 end
				assert_eq(n, 1, "a malformed or missing mac records nothing")
				inform.handle_response(
					'{"_type":"cmd","cmd":"unauthorize-guest","mac":"00:00:5e:00:53:01"}', st, {})
				assert_nil(next(st.guest_authorized), "unauthorize-guest drops it")
			end)
			inform._state.save = save
			if not ok then error(err, 0) end
		end
	},
	{
		name = "inform: the lab's portal push is enforced with the ledger; authorize-guest rebuilds it",
		fn = function()
			local orig = {gg = inform._guestguard, uci = inform._ucihelper, stderr = io.stderr,
				save = inform._state.save}
			local log = {}
			io.stderr = {write = function(_, s) log[#log + 1] = s end}
			inform._state.save = function() end
			local calls = {}
			inform._guestguard = setmetatable({reconcile = function(spec, names, live)
				calls[#calls + 1] = {spec = spec, names = names, live = live}
				return true
			end}, {__index = orig.gg})
			inform._ucihelper = setmetatable({
				ap_ifnames = function() return {} end,
				ap_ifnames_for_ssids = function() return {"phy0-ap1"} end,
			}, {__index = orig.uci})
			local f = assert(io.open("tests/fixtures/system_cfg_guest_portal_lab.txt"))
			local raw = f:read("*a"); f:close()
			local st = sample_state({adopted = true, guest_authorized = {["02:00:00:00:00:01"] = 1}})
			local ok, err = pcall(function()
				inform.handle_response(cjson.encode({_type = "setparam", system_cfg = raw}), st, {config = {}})
				inform.handle_response('{"_type":"cmd","cmd":"authorize-guest","mac":"02:00:00:00:00:02"}', st, {})
				inform.handle_response('{"_type":"cmd","cmd":"authorize-guest","mac":"02:00:00:00:00:03"}', st,
					{config = {guest_isolation = false}})
			end)
			inform._guestguard, inform._ucihelper, io.stderr, inform._state.save =
				orig.gg, orig.uci, orig.stderr, orig.save
			assert_true(ok, tostring(err))
			assert_eq(st.guest.portal_url, "http://192.0.2.2:8880/guest/s/default/", "enforced, recorded")
			assert_eq(table.concat(calls[1].live.macs, ","), "02:00:00:00:00:01", "built with the ledger")
			assert_contains(table.concat(log), "captive portal on for Lobby", "and said")
			assert_true(#calls >= 2, "authorize-guest rebuilt it; not with guest_isolation off")
			assert_eq(table.concat(calls[2].live.macs, ","), "02:00:00:00:00:01,02:00:00:00:00:02", "with the new MAC")
			assert_eq(table.concat(calls[2].names, ","), "phy0-ap1", "on the recorded VAPs")
		end
	},
	{
		name = "inform packet: selfrun_guest_mode is kept from mgmt_cfg; only off is off",
		fn = function()
			local st = sample_state({adopted = true})
			local function push(m)
				local ok, err = pcall(inform.handle_response,
					cjson.encode({_type = "setparam", mgmt_cfg = m}), st, {config = {}})
				assert_true(ok, tostring(err))
			end
			push("selfrun_guest_mode=pass\n")
			assert_eq(st.guest_selfrun, "pass", "pass")
			push("selfrun_guest_mode=off\n")
			assert_eq(st.guest_selfrun, "off", "off")
			push("selfrun_guest_mode=weird\n")
			assert_eq(st.guest_selfrun, "pass", "like the firmware, only off is off")
			push("selfrun_guest_mode=off\n")
			push("led_enabled=true\n")
			assert_eq(st.guest_selfrun, "off", "absent: unchanged")
		end
	},
	{
		name = "inform: selfrun starts after 3 unanswered informs; pass opens the portal, off takes the guest WLANs down",
		fn = function()
			local orig = {stderr = io.stderr, save = inform._state.save, ws = inform._wlansched,
				gg = inform._guestguard, uci = inform._ucihelper}
			local logged = {}
			io.stderr = {write = function(_, s) logged[#logged + 1] = s end}
			inform._state.save = function() end
			local rebuilt, links = {}, {}
			inform._guestguard = setmetatable({reconcile = function(_, _, live)
				rebuilt[#rebuilt + 1] = live.selfrun
				return true
			end}, {__index = orig.gg})
			inform._ucihelper = setmetatable({ap_ifnames_for_ssids = function() return {"phy0-ap1", "phy1-ap1"} end},
				{__index = orig.uci})
			local link, beacon_ok = {["phy0-ap1"] = true, ["phy1-ap1"] = true}, true
			inform._wlansched = setmetatable({
				set_bss = function(n, up)
					links[#links + 1] = (up and "up " or "down ") .. n
					if up and not beacon_ok then return false end
					link[n] = up
					return true
				end,
				is_up = function(n) return link[n] end,
			}, {__index = orig.ws})
			inform._inform_fails, inform._guest_selfrun_on = 0, false
			local ok, err = pcall(function()
				local st = {guest = {enabled = true, ssids = {"Lobby"}, ifnames = {"phy0-ap1", "phy1-ap1"},
					portal_url = "http://192.0.2.2/"}}
				local cfg = {config = {}}
				local function tick(up) inform._guest_selfrun(st, cfg, up) end
				-- never told: pass
				tick(true); tick(false); tick(false)
				assert_eq(#rebuilt, 0, "two failures: the portal holds")
				tick(false)
				assert_eq(rebuilt[1], true, "the third: guests let through")
				tick(false)
				assert_eq(#rebuilt, 1, "once")
				assert_eq(#links, 0, "pass leaves the WLANs up")
				tick(true)
				assert_eq(rebuilt[2], false, "the first answer closes it again")
				tick(false); tick(false); tick(true); tick(false); tick(false)
				assert_eq(#rebuilt, 2, "the count restarts at each answer")
				tick(true)

				st.guest_selfrun = "off"
				tick(false); tick(false)
				assert_eq(#links, 0, "off: nothing before the third failure")
				tick(false)
				assert_eq(table.concat(links, ", "), "down phy0-ap1, down phy1-ap1", "off: the guest WLANs go down")
				assert_eq(#rebuilt, 2, "off never opens the portal")
				assert_eq(table.concat(st.guest_vaps_down, " "), "phy0-ap1 phy1-ap1", "kept for a restart")
				tick(false); tick(false)
				assert_eq(#links, 2, "once")
				-- a daemon restart while down: module state is fresh, the ledger is not
				inform._inform_fails, inform._guest_selfrun_on = 0, false
				tick(false)
				assert_eq(#links, 2, "still no controller after the restart: they stay down")
				beacon_ok = false
				tick(true)
				assert_eq(table.concat(st.guest_vaps_down, " "), "phy0-ap1 phy1-ap1",
					"a beacon that did not restart stays in the ledger")
				beacon_ok = true
				links = {}
				tick(true)
				assert_eq(table.concat(links, ", "), "up phy0-ap1, up phy1-ap1", "the next answer retries")
				assert_nil(st.guest_vaps_down, "ledger cleared")
				assert_eq(#rebuilt, 2, "and the portal was never opened")

				st.guest_selfrun = "pass"
				st.guest.portal_url = nil
				tick(false); tick(false); tick(false)
				assert_eq(#rebuilt, 2, "portal not enforced: nothing to open")
				local all = table.concat(logged)
				assert_contains(all, "letting guests through", "said: pass")
				assert_contains(all, "guest WLANs down (phy0-ap1 phy1-ap1)", "said: off")
				assert_contains(all, "could not put guest WLANs back on the air", "said: the failure")
				assert_contains(all, "guest WLANs back up", "said: back up")
			end)
			io.stderr, inform._state.save, inform._wlansched, inform._guestguard, inform._ucihelper =
				orig.stderr, orig.save, orig.ws, orig.gg, orig.uci
			inform._inform_fails, inform._guest_selfrun_on = 0, false
			if not ok then error(err, 0) end
		end
	},
	{
		name = "inform: the portal listener follows the enforced portal, with a guest_token",
		fn = function()
			local orig = {gp = inform._guestportal, save = inform._state.save}
			inform._state.save = function() end
			local closed = 0
			local server = {close = function() closed = closed + 1 end}
			local binds = 0
			inform._guestportal = setmetatable({listen = function() binds = binds + 1; return server end},
				{__index = orig.gp})
			local st = sample_state({guest = {enabled = true, ssids = {"Lobby"}, portal_url = "http://192.0.2.2/"}})
			local ok, err = pcall(function()
				assert_true(inform._guest_listen(st, {config = {}}), "listening")
				assert_true(inform._guest_listen(st, {config = {}}), "still")
				assert_eq(binds, 1, "bound once")
				assert_true(st.guest_token:match("^%x+$") and #st.guest_token == 32, "a 32-hex token")
				local token = st.guest_token
				inform._guest_listen(st, {config = {}})
				assert_eq(st.guest_token, token, "kept")
				assert_false(inform._guest_listen(st, {config = {guest_isolation = false}}), "option off")
				assert_eq(closed, 1, "closed")
				st.guest.portal_url = nil
				assert_false(inform._guest_listen(st, {config = {}}), "portal not enforced")
				assert_nil(inform._guest_server, "no listener")
			end)
			inform._guestportal, inform._state.save = orig.gp, orig.save
			inform._guest_server = nil
			if not ok then error(err, 0) end
		end
	},
	{
		name = "inform: _sleep answers guests until the deadline, and does not spin on an empty accept",
		fn = function()
			local clock = 0
			local selects = {}
			local sock = {}
			local fake = {
				gettime = function() return clock end,
				select = function(r, _, t)
					selects[#selects + 1] = r and #r or 0
					if r then clock = clock + 1; return {sock} end
					clock = clock + t
					return {}
				end,
			}
			local served = 0
			inform._sleep(fake, 3, {{sock = sock, fn = function() served = served + 1; return true end}})
			assert_eq(served, 3, "one answer per readable select")
			assert_eq(clock, 3, "until the deadline")
			clock, served, selects = 0, 0, {}
			inform._sleep(fake, 5, {{sock = sock, fn = function() served = served + 1; return false end}})
			assert_eq(served, 1, "readable, nothing to take: stop serving")
			assert_eq(clock, 5, "and sleep the rest")
			clock = 0
			inform._sleep(fake, 2, nil)
			assert_eq(clock, 2, "no listener: a plain sleep")
		end
	},
	{
		name = "inform packet: unauthorize-guest disconnects the guest everywhere, at most once a minute",
		fn = function()
			local orig = {uci = inform._ucihelper, save = inform._state.save, time = inform._time}
			local kicked = {}
			inform._ucihelper = setmetatable({disconnect_station = function(m) kicked[#kicked + 1] = m end},
				{__index = orig.uci})
			inform._state.save = function() end
			local now = 1000
			inform._time = function() return now end
			provision._guest_kicked = {}
			local ok, err = pcall(function()
				local st = sample_state({adopted = true, guest_authorized = {["00:00:5e:00:53:01"] = 1}})
				local function unauth(mac)
					inform.handle_response('{"_type":"cmd","cmd":"unauthorize-guest","mac":"' .. mac .. '"}', st, {})
				end
				unauth("00:00:5E:00:53:01")
				assert_eq(table.concat(kicked, ","), "00:00:5e:00:53:01", "kicked, lowercased")
				assert_nil(st.guest_authorized["00:00:5e:00:53:01"], "and unauthorized first")
				now = 1030
				unauth("00:00:5e:00:53:01")
				assert_eq(#kicked, 1, "a repeat inside the hold is not kicked again")
				now = 1061
				unauth("00:00:5e:00:53:01")
				assert_eq(#kicked, 2, "after the hold it is")
				unauth("x;reboot")
				assert_eq(#kicked, 2, "a malformed MAC never reaches a command line")
				inform.handle_response('{"_type":"cmd","cmd":"authorize-guest","mac":"aa:bb:cc:dd:ee:02"}', st, {})
				assert_eq(#kicked, 2, "authorize-guest kicks nobody")
			end)
			inform._ucihelper, inform._state.save, inform._time = orig.uci, orig.save, orig.time
			provision._guest_kicked = {}
			if not ok then error(err, 0) end
		end
	},
	{
		name = "inform packet: system_cfg records the portal WLANs; portal off clears them; a partial push keeps them",
		fn = function()
			-- Shape from the 10.4.57 lab capture (PROTOCOL-VALIDATION.md,
			-- "Guest portal"): wireless.<n>.is_guest per WLAN, one
			-- redirector.status for the site, "disabled" when off.
			local function push(st, sys)
				local ok, err = pcall(inform.handle_response,
					cjson.encode({_type = "setparam", system_cfg = sys}), st, {config = {}})
				assert_true(ok, tostring(err))
			end
			local function full(portal)
				return "aaa.1.id=w1\nwireless.1.ssid=g\nwireless.1.parent=wifi0\n"
					.. "wireless.1.is_guest=true\naaa.2.id=w2\nwireless.2.ssid=h\n"
					.. "wireless.2.parent=wifi0\nwireless.2.is_guest=false\n"
					.. "redirector.status=" .. portal .. "\n"
			end
			local st = sample_state({adopted = true})
			push(st, full("enabled"))
			assert_true(st.guest_wlans.w1, "the guest WLAN needs the portal")
			assert_nil(st.guest_wlans.w2, "the other WLAN does not")
			push(st, "qos.if.1.devname=eth0\n")
			assert_true(st.guest_wlans.w1, "a push without redirector.status leaves the record")
			push(st, full("disabled"))
			assert_nil(next(st.guest_wlans), "portal off: no WLAN needs it")
		end
	},
	{
		name = "inform: an unknown cmd, response type and field land in the ledger, redacted",
		fn = function()
			local orig = inform._unhandled
			local u = dofile("src/unifi/unhandled.lua")
			u._reset(false)
			inform._unhandled = u
			local st = sample_state({adopted = true})
			inform.handle_response('{"_type":"cmd","cmd":"mesh-halt","radio":"na"}', st, {})
			inform.handle_response('{"_type":"frobnicate","x_passphrase":"hunter22"}', st, {})
			inform.handle_response('{"_type":"noop","interval":10,"brand_new":1}', st, {})
			inform.handle_response('{"_type":"cmd","cmd":"kick-sta","mac":"aa:bb:cc:00:11:22"}', st, {})
			local e = u.entry("cmd", "mesh-halt")
			assert_true(e ~= nil, "unknown cmd recorded")
			assert_eq(e.payload.radio, "na", "with its body")
			assert_nil(u.entry("cmd", "kick-sta"), "a handled cmd is not")
			local r = u.entry("response", "frobnicate")
			assert_eq(r.payload.x_passphrase, "<redacted>", "secrets redacted by name")
			assert_true(u.entry("field", "noop.brand_new") ~= nil, "unknown noop field recorded")
			assert_nil(u.entry("field", "noop.interval"), "a read field is not")
			inform._unhandled = orig
		end
	},
	{
		name = "inform: an unhandled cmd or _type is logged by name with its count",
		fn = function()
			local orig = inform._unhandled
			local u = dofile("src/unifi/unhandled.lua")
			u._reset(false)
			inform._unhandled = u
			local st = sample_state({adopted = true})
			local out = with_stderr(function()
				inform.handle_response('{"_type":"cmd","cmd":"unset-locate"}', st, {})
			end)
			assert_nil(out:find("unhandled", 1, true), "a handled cmd is not reported")
			local r1, r2
			out = with_stderr(function()
				r1 = inform.handle_response('{"_type":"cmd","cmd":"clear-counters"}', st, {})
				r2 = inform.handle_response('{"_type":"cmd","cmd":"clear-counters"}', st, {})
			end)
			assert_contains(out, "unhandled cmd 'clear-counters' (1 seen)", "first sighting")
			assert_contains(out, "unhandled cmd 'clear-counters' (2 seen)", "counted per name")
			assert_true(r1 and r2, "an unhandled cmd still re-informs at once")
			out = with_stderr(function()
				inform.handle_response('{"_type":"cmd","cmd":"x y\\n' .. ("z"):rep(80) .. '"}', st, {})
			end)
			assert_contains(out, "unhandled cmd 'x?y?", "controller-supplied name is reduced to one token")
			assert_contains(out, "inform: cmd: x?y?", "in the generic cmd line too")
			assert_nil(out:find(("z"):rep(48), 1, true), "and capped in length")
			out = with_stderr(function()
				inform.handle_response('{"_type":"setstate"}', st, {})
				inform.handle_response('{"cfgversion":"abc"}', st, {})
			end)
			assert_contains(out, "unhandled _type 'setstate' (1 seen)", "an unknown _type is reported")
			local _, n = out:gsub("unhandled", "")
			assert_eq(n, 1, "a response with no _type is not logged")
			inform._unhandled = orig
		end
	},
	{
		name = "inform: config keys no pass reads are ledgered, values redacted",
		fn = function()
			local orig = inform._unhandled
			local u = dofile("src/unifi/unhandled.lua")
			u._reset(false)
			inform._unhandled = u
			inform._report_dropped_keys("system_cfg",
				"qos.if.1.name=eth0\nqos.if.2.name=eth1\nfoo.psk=s3cret\nbridge.1.devname=br0\n",
				{"^bridge%."})
			local e = u.entry("system_cfg", "qos.if.<n>.name")
			assert_eq(e.payload.occurrences, 2, "one row per key shape")
			assert_eq(e.payload.sample, "qos.if.1.name", "first key kept")
			assert_eq(u.entry("system_cfg", "foo.psk").payload.value, "<redacted>", "secret value redacted")
			assert_nil(u.entry("system_cfg", "bridge.<n>.devname"), "recognised keys are not ledgered")
			inform._unhandled = orig
		end
	},
	{
		name = "inform: controller_system=false leaves timezone/NTP/cron alone",
		fn = function()
			local orig = inform._sysconf
			local applied = {}
			inform._sysconf = {parse = function() return {timezone = "CET-1"} end,
				apply = function(sc, gate) applied[#applied + 1] = gate end}
			local st = sample_state({adopted = true})
			local sys = '{"_type":"setparam","system_cfg":"system.timezone=CET-1\\n"}'
			inform.handle_response(sys, st, {config = {controller_system = false}})
			assert_eq(#applied, 0, "off: not applied")
			inform.handle_response(sys, st, {config = {controller_system = {ntp = false}}})
			assert_eq(#applied, 1, "a table: applied")
			assert_eq(applied[1].ntp, false, "with the gate passed through")
			inform._sysconf = orig
		end
	},
	{
		name = "inform: an 11k-scan request makes the next beacon request due, a stale or future-dated one does not",
		fn = function()
			local file = "/tmp/openuf_test_scan_request"
			local orig_file, orig_time, orig_stderr = inform.SCAN_REQUEST_FILE, inform._time, io.stderr
			io.stderr = {write = function() end}
			inform.SCAN_REQUEST_FILE = file
			inform._time = function() return 1000 end
			local f = io.open(file, "w"); f:write("990\n"); f:close()
			assert_true(inform._scan_requested(), "fresh request honoured")
			assert_nil(io.open(file, "r"), "and consumed")
			f = io.open(file, "w"); f:write("10\n"); f:close()
			assert_false(inform._scan_requested(), "stale request ignored")
			assert_false(inform._scan_requested(), "nothing waiting")
			-- Dated an hour ahead: the clock was stepped back since it was
			-- written, so its age cannot be judged.
			f = io.open(file, "w"); f:write("4600\n"); f:close()
			assert_false(inform._scan_requested(), "future-dated request ignored")
			assert_nil(io.open(file, "r"), "but still removed")
			inform.SCAN_REQUEST_FILE, inform._time, io.stderr = orig_file, orig_time, orig_stderr
		end
	},
	{
		name = "inform: a setparam's timezone/NTP/cron blocks reach sysconf, and are not reported as dropped",
		fn = function()
			local orig = {sysconf = inform._sysconf, stderr = io.stderr}
			local parsed_from, applied
			inform._sysconf = {
				parse = function(raw) parsed_from = raw; return {timezone = "CET-1CEST,M3.5.0,M10.5.0/3"} end,
				apply = function(sc) applied = sc; return {} end,
			}
			local logged = {}
			io.stderr = {write = function(_, ...)
				for _, v in ipairs({...}) do logged[#logged + 1] = tostring(v) end
			end}
			-- The dropped-key report is gated on debug_dump_file, which
			-- handle_response reads off cfg on every call.
			local sys_raw = "system.timezone=CET-1CEST,M3.5.0,M10.5.0/3\n"
				.. "locale.timezone=CET-1CEST,M3.5.0,M10.5.0/3\n"
				.. "ntpclient.status=enabled\nntpclient.1.server=0.ubnt.pool.ntp.org\n"
				.. "cron.status=enabled\ncron.1.status=enabled\ncron.1.user=pusheduser\n"
				.. "cron.1.job.1.schedule=0 4 * * *\ncron.1.job.1.cmd=syswrapper.sh 11k-scan\n"
			local ok, err = pcall(inform.handle_response,
				cjson.encode({_type = "setparam", system_cfg = sys_raw}),
				sample_state({adopted = true}), {config = {debug_dump_file = "/dev/null"}})
			inform._sysconf, io.stderr = orig.sysconf, orig.stderr
			inform._debug_dropped_keys = false
			assert_true(ok, "handle_response survives: " .. tostring(err))
			assert_eq(parsed_from, sys_raw, "sysconf parses the whole system_cfg")
			assert_eq(applied and applied.timezone, "CET-1CEST,M3.5.0,M10.5.0/3", "and applies what it parsed")
			local out = table.concat(logged)
			assert_contains(out, "cron.<n>.user", "the ignored cron user is still reported as dropped")
			for _, k in ipairs({"system.timezone", "locale.timezone", "ntpclient.", "cron.status",
					"cron.<n>.status", "cron.<n>.job"}) do
				assert_nil(out:find(k, 1, true), k .. " is recognized, not dropped")
			end
		end
	},
	{
		name = "inform: the status file records the last success and failure",
		fn = function()
			local file = "/tmp/openuf_test_status"
			local orig = inform.STATUS_FILE
			inform.STATUS_FILE = file
			inform._status = {}
			local st = sample_state({adopted = true, cfgversion = "abc"})
			inform._write_status(st, {last_fail = 5, last_fail_msg = "HTTP 400\nbad"})
			inform._write_status(st, {last_ok = 9, last_type = "noop"})
			local fh = io.open(file, "r"); local txt = fh:read("*a"); fh:close()
			assert_true(txt:find("last_ok=9\n", 1, true) ~= nil, "success")
			assert_true(txt:find("last_fail=5\n", 1, true) ~= nil, "failure carried forward")
			assert_true(txt:find("last_fail_msg=HTTP 400 bad\n", 1, true) ~= nil, "one line")
			assert_true(txt:find("adopted=true\n", 1, true) ~= nil, "adoption")
			assert_true(txt:find("cfgversion=abc\n", 1, true) ~= nil, "cfgversion")
			os.remove(file)
			inform.STATUS_FILE = orig
		end
	},
	{
		name = "inform: queued connection events go out as notification informs, a failure keeps them",
		fn = function()
			local ev = inform._staevents
			ev._reset()
			local orig = {post = inform.http_post, build = inform.build_packet,
				parse = inform.parse_packet, handle = inform.handle_response}
			local sent, fail = {}, false
			inform.build_packet = function(js) return js end
			inform.http_post = function(_, body)
				if fail then return nil, "down" end
				sent[#sent + 1] = cjson.decode(body)
				return "x"
			end
			inform.parse_packet = function() return '{"_type":"noop"}' end
			inform.handle_response = function() return false end
			inform._last_identity = {mac = "00:11:22:33:44:55", model = "U6IW"}
			ev.observe({}, 0, 0)
			ev.observe({["aa:bb:cc:00:00:01"] = {vap = "v0", uptime = 1, signal = -40}}, 10, 10,
				{connections = {["aa:bb:cc:00:00:01"] = {auth = 8970000, assoc = 8974000,
					authorized = 9000000, dns = 9300000}}})
			-- The association is a roam report, from hostapd's own events.
			ev.roam_ingest({
				{t = 9, ev = "assoc", mac = "aa:bb:cc:00:00:01", ifname = "wlan0", signal = -40},
				{t = 9, ev = "sta-authorized", mac = "aa:bb:cc:00:00:01", ifname = "wlan0", alg = "sae"},
			}, {wlan0 = "v0"})
			local st = sample_state({adopted = true})
			fail = true
			assert_eq(inform._send_sta_events(st, {}), 0, "controller down: nothing sent")
			assert_eq(ev.pending(), 2, "and nothing lost")
			fail = false
			assert_eq(inform._send_sta_events(st, {}), 2, "both sent")
			assert_eq(sent[1].inform_as_notif, true, "as notification informs")
			assert_eq(sent[1].notif_payload.event_type, "association", "in order")
			assert_eq(sent[2].notif_payload.event_type, "success", "in order")
			assert_eq(sent[1].model, "U6IW", "with the identity")
			inform.http_post, inform.build_packet = orig.post, orig.build
			inform.parse_packet, inform.handle_response = orig.parse, orig.handle
			ev._reset()
		end
	},
	{
		name = "inform: _roam_poll reads both collector logs and sends a roam report at once",
		fn = function()
			local ev, ph = inform._staevents, inform._staphase
			ev._reset()
			local orig = {read = ph.read_roam, drain = ph.drain_fdb, send = inform._send_sta_events,
				vaps = inform._last_vap_by_ifname, st = inform._roam_st, id = inform._last_identity,
				seq = inform._roam_seq}
			local log = "1 100.10 assoc aa:bb:cc:00:00:01 phy1-ap0 -61 -\n"
				.. "2 100.20 sta-authorized aa:bb:cc:00:00:01 phy1-ap0 - ft\n"
			local fdb = nil
			ph.read_roam = function() return log end
			ph.drain_fdb = function() local f = fdb; fdb = nil; return f end
			local sends = 0
			inform._send_sta_events = function() sends = sends + 1; return 0 end
			inform._last_vap_by_ifname = {["phy1-ap0"] = "openuf_radio1_home"}
			inform._roam_st, inform._last_identity, inform._roam_seq = sample_state({adopted = true}), {}, 0
			local ok, err = pcall(function()
				assert_eq(inform._roam_poll(), 1, "the association")
				assert_eq(sends, 1, "sent at once")
				assert_eq(inform._roam_poll(), 0, "the same log again: nothing new")
				assert_eq(sends, 1, "and nothing sent")
				fdb = "105.00 fdb aa:bb:cc:00:00:01 dev eth1 master br-lan \n"
				assert_eq(inform._roam_poll(), 1, "the address moved to the uplink: sta_roam")
				assert_eq(ev._roam_queue[2].event_type, "sta_roam", "queued behind the association")
			end)
			ph.read_roam, ph.drain_fdb, inform._send_sta_events = orig.read, orig.drain, orig.send
			inform._last_vap_by_ifname, inform._roam_st, inform._last_identity = orig.vaps, orig.st, orig.id
			inform._roam_seq = orig.seq
			ev._reset()
			if not ok then error(err, 0) end
		end
	},
	{
		name = "inform: _roam_poll queues a radar hit once and sends it at once",
		fn = function()
			local ev, ph = inform._staevents, inform._staphase
			ev._reset()
			ev._log = function() end
			local orig = {read = ph.read_roam, drain = ph.drain_fdb, send = inform._send_sta_events,
				st = inform._roam_st, id = inform._last_identity, seq = inform._roam_seq}
			local log = "1 100.10 radar 5500 2 5530\n"
			ph.read_roam = function() return log end
			ph.drain_fdb = function() return nil end
			local sent = {}
			inform._send_sta_events = function() sent[#sent + 1] = ev.peek() return 0 end
			inform._roam_st, inform._last_identity, inform._roam_seq = sample_state({adopted = true}), {}, 0
			local ok, err = pcall(function()
				assert_eq(inform._roam_poll(), 1, "the hit")
				assert_eq(#sent, 1, "sent at once")
				assert_eq(sent[1].event_string, "EVT_AP_RadarDetected", "the radar event")
				assert_eq(sent[1].channel, "100", "channel")
				assert_eq(inform._roam_poll(), 0, "the same log again: nothing new")
				assert_eq(#sent, 1, "and nothing sent")
			end)
			ph.read_roam, ph.drain_fdb, inform._send_sta_events = orig.read, orig.drain, orig.send
			inform._roam_st, inform._last_identity, inform._roam_seq = orig.st, orig.id, orig.seq
			ev._reset()
			if not ok then error(err, 0) end
		end
	},
	{
		name = "inform: a clean push becomes cfgversion_effective",
		fn = function()
			local st = sample_state({adopted = true, cfgversion = "new"})
			assert_true(inform._settle_cfgversion(st, {}, "old", true), "ok")
			assert_eq(st.cfgversion_effective, "new", "effective")
			assert_eq(st.cfgversion, "new", "echoed")
		end
	},
	{
		name = "inform: a failed push reports the old cfgversion a bounded number of times",
		fn = function()
			local real = io.stderr
			io.stderr = {write = function() end}
			local st = sample_state({adopted = true, cfgversion = "new", cfgversion_effective = "old"})
			assert_false(inform._settle_cfgversion(st, {}, "old", false), "failed")
			assert_eq(st.cfgversion, "old", "old version reported: the controller re-pushes")
			st.cfgversion = "new"
			inform._settle_cfgversion(st, {}, "old", false)
			assert_eq(st.cfgversion, "old", "second attempt")
			st.cfgversion = "new"
			inform._settle_cfgversion(st, {}, "old", false)
			assert_eq(st.cfgversion, "new", "then echoed, so it stops cycling")
			assert_eq(st.cfgversion_effective, "old", "but never reported as applied")
			local fresh = sample_state({adopted = true, cfgversion = "first"})
			inform._settle_cfgversion(fresh, {}, nil, false)
			assert_eq(fresh.cfgversion, "first", "the adoption push is never held back")
			io.stderr = real
		end
	},
	{
		name = "inform: the payload carries cfgversion_effective",
		fn = function()
			local st = sample_state({adopted = true, cfgversion = "b", cfgversion_effective = "a"})
			local d = cjson.decode(inform.build_json(st, nil, {uap = {model = "U6IW", fw = {ver = "6.8.2.1"}}}))
			assert_eq(d.cfgversion, "b", "cfgversion")
			assert_eq(d.cfgversion_effective, "a", "effective: not applied successfully")
		end
	},
	{
		name = "inform: the netmask comes from the prefix of the interface holding the address",
		fn = function()
			local orig = inform._run_cmd
			inform._run_cmd = function()
				return "2: br-lan.1    inet 10.0.0.4/16 brd 10.0.255.255 scope global br-lan.1\n"
					.. "3: lo    inet 127.0.0.1/8 scope host lo\n"
			end
			assert_eq(inform._netmask_of("10.0.0.4"), "255.255.0.0", "/16")
			assert_eq(inform._netmask_of("127.0.0.1"), "255.0.0.0", "/8")
			assert_nil(inform._netmask_of("192.0.2.1"), "unknown address")
			inform._run_cmd = function() return "x inet 10.1.2.3/26 y" end
			assert_eq(inform._netmask_of("10.1.2.3"), "255.255.255.192", "/26")
			inform._run_cmd = orig
		end
	},
	{
		name = "inform: netmask is withheld until adopted (it makes the controller adopt over SSH)",
		fn = function()
			local ufhw = {uap = {model = "U6IW", fw = {ver = "6.8.2.1"}}}
			local st = sample_state({adopted = false, netmask = "255.255.254.0"})
			local d = cjson.decode(inform.build_json(st, nil, ufhw))
			assert_nil(d.netmask, "unadopted: no subnet, so L3 adoption over inform")
			st.adopted = true
			d = cjson.decode(inform.build_json(st, nil, ufhw))
			assert_eq(d.netmask, "255.255.254.0", "adopted: reported")
		end
	},
	{
		name = "inform: an authkey rotation is accepted over the adopted channel only",
		fn = function()
			local key1, key2 = string.rep("1", 32), string.rep("2", 32)
			local st = sample_state({adopted = true, authkey = key1})
			local again = inform.handle_response('{"_type":"setparam","mgmt_cfg":"authkey=' .. key2 .. '\\n"}', st, {})
			assert_eq(st.authkey, key2, "rotated")
			assert_true(again, "re-informs at once under the new key")
			local st2 = sample_state({adopted = true, authkey = state.DEFAULT_KEY})
			inform.handle_response('{"_type":"setparam","mgmt_cfg":"authkey=' .. key2 .. '\\n"}', st2, {})
			assert_eq(st2.authkey, state.DEFAULT_KEY, "never from a default-key channel once adopted")
		end
	},
	{
		name = "inform: _tick feeds the network rollback window",
		fn = function()
			local orig = {
				build_json = inform.build_json, build_packet = inform.build_packet,
				http_post = inform.http_post, parse_packet = inform.parse_packet,
				reload = inform._reload_if_changed, rrm = inform._rrm_tick,
				nm = inform._netmodel, stderr = io.stderr,
			}
			io.stderr = {write = function() end}
			local seen = {}
			inform._netmodel = {check = function(_, ok) seen[#seen + 1] = ok return nil end}
			inform._reload_if_changed = function(_, _, last) return last end
			inform._rrm_tick = function() return false end
			inform.build_json = function() return "{}" end
			inform.build_packet = function() return "pkt" end
			local ctx = {interval = 10, backoff = 10}
			local st = sample_state({adopted = true, netmodel_pending = {fp = "x"}})
			inform.http_post = function() return nil, "connect failed" end
			inform._tick(st, {}, nil, ctx)
			inform.http_post = function() return "body" end
			inform.parse_packet = function() return '{"_type":"noop"}' end
			inform._tick(st, {}, nil, ctx)
			assert_eq(seen[1], false, "a failed inform counts against the window")
			assert_eq(seen[2], true, "an answered inform confirms")
			io.stderr = orig.stderr
			inform.build_json, inform.build_packet, inform.http_post, inform.parse_packet,
				inform._reload_if_changed, inform._rrm_tick, inform._netmodel =
				orig.build_json, orig.build_packet, orig.http_post, orig.parse_packet,
				orig.reload, orig.rrm, orig.nm
		end
	},
	{
		name = "inform: no inform while the AP has no address, then the first heartbeat after it has one",
		fn = function()
			-- UniFi firmware's mcad waits on /var/run/ipready.br0 rather than
			-- inform with 0.0.0.0, and reads br0's address for every inform.
			local orig = {
				build_json = inform.build_json, build_packet = inform.build_packet,
				http_post = inform.http_post, parse_packet = inform.parse_packet,
				handle_response = inform.handle_response, nm = inform._netmodel,
				reload = inform._reload_if_changed, rrm = inform._rrm_tick,
				read_ip = inform._read_ip, block = inform._block_resync,
				netmask = inform._netmask_of, stderr = io.stderr,
			}
			local log = {}
			io.stderr = {write = function(_, m) log[#log + 1] = m end}
			inform._reload_if_changed = function(_, _, last) return last end
			inform._rrm_tick = function() return false end
			inform._netmask_of = function() return "255.255.255.0" end
			local resyncs = 0
			inform._block_resync = function() resyncs = resyncs + 1 end
			local checks = {}
			inform._netmodel = {check = function(_, ok) checks[#checks + 1] = ok return nil end}
			local reported
			inform.build_json = function(st) reported = st.ip; return "{}" end
			inform.build_packet = function() return "pkt" end
			local posts = 0
			inform.http_post = function() posts = posts + 1; return "body" end
			inform.parse_packet = function() return '{"_type":"noop"}' end
			inform.handle_response = function() return false end
			local addr
			inform._read_ip = function() return addr end
			local ok, err = pcall(function()
				local ctx = {interval = 10, backoff = 10}
				local st = sample_state({adopted = true, ip = "192.0.2.7", netmodel_pending = {fp = "x"}})

				assert_eq(inform._tick(st, nil, nil, ctx), 10, "no address: the normal cadence")
				assert_eq(posts, 0, "and no inform")
				assert_nil(st.ip, "the address read earlier is gone with it")
				assert_nil(st.netmask, "and its netmask")
				assert_eq(resyncs, 1, "the local resyncs still run")
				assert_eq(checks[1], false, "the rollback window counts it as unanswered")
				assert_eq(#log, 1, "the wait is logged")
				assert_true(log[1]:find("waiting for an IPv4 address on eth1", 1, true) ~= nil, log[1])
				inform._tick(st, nil, nil, ctx)
				assert_eq(posts, 0, "still no inform")
				assert_eq(#log, 1, "logged once per wait, not per heartbeat")

				st.netmodel_pending = nil
				addr = "192.0.2.3"
				inform._tick(st, nil, nil, ctx)
				assert_eq(posts, 1, "the next heartbeat informs")
				assert_eq(reported, "192.0.2.3", "with the new address")
				assert_eq(st.netmask, "255.255.255.0", "and its netmask")
				assert_true(log[2]:find("address 192.0.2.3", 1, true) ~= nil, tostring(log[2]))
				inform._tick(st, nil, nil, ctx)
				assert_eq(#log, 2, "an unchanged address is not logged again")

				addr = "192.0.2.4"
				inform._tick(st, nil, nil, ctx)
				assert_eq(reported, "192.0.2.4", "a renewal that moved it is reported at once")
				assert_eq(posts, 3, "every heartbeat with an address informs")

				-- A read that throws is not proof of no address.
				inform._read_ip = function() error("boom") end
				inform._tick(st, nil, nil, ctx)
				assert_eq(posts, 4, "a failed read still informs")
				assert_eq(reported, "192.0.2.4", "with the last address")
			end)
			io.stderr = orig.stderr
			inform.build_json, inform.build_packet, inform.http_post, inform.parse_packet,
				inform.handle_response, inform._netmodel, inform._reload_if_changed,
				inform._rrm_tick, inform._read_ip, inform._block_resync, inform._netmask_of =
				orig.build_json, orig.build_packet, orig.http_post, orig.parse_packet,
				orig.handle_response, orig.nm, orig.reload, orig.rrm, orig.read_ip,
				orig.block, orig.netmask
			if not ok then error(err, 0) end
		end
	},
	{
		name = "inform: _read_ip asks announce for lan_cpueth, as a dotted string",
		fn = function()
			local announce = require("announce")
			local orig = announce.get_ip
			local asked = {}
			announce.get_ip = function(iface)
				asked[#asked + 1] = iface
				if iface == "eth0" then return {192, 0, 2, 9} end
				return nil
			end
			local ok, err = pcall(function()
				assert_eq(real_read_ip({net = {lan_cpueth = "eth0"}}), "192.0.2.9", "formatted")
				assert_nil(real_read_ip({net = {lan_cpueth = "eth2"}}), "none on eth2")
				assert_nil(real_read_ip(nil), "nor on the eth1 default")
				assert_eq(table.concat(asked, " "), "eth0 eth2 eth1", "asks the configured port")
			end)
			announce.get_ip = orig
			if not ok then error(err, 0) end
		end
	},
	{
		name = "inform: _release_disabled drops the nft tables and the cron job of features switched off",
		fn = function()
			local orig = {l2 = inform._l2guard, dw = inform._dnswatch, sc = inform._sysconf, gg = inform._guestguard}
			local calls = {}
			inform._l2guard = {reconcile = function(spec) calls[#calls + 1] = "l2guard:" .. tostring(spec) end}
			inform._guestguard = {reconcile = function(spec) calls[#calls + 1] = "guest:" .. tostring(spec) end}
			inform._dnswatch = {remove = function() calls[#calls + 1] = "dnswatch" end}
			inform._sysconf = {
				enabled = orig.sc.enabled,
				apply_cron = function(c) calls[#calls + 1] = "cron:" .. tostring(c.enabled) end,
			}
			inform._release_disabled({config = {l2guard = false, sta_events = false, controller_system = false,
				guest_isolation = false}})
			assert_eq(table.concat(calls, ","), "l2guard:nil,guest:nil,dnswatch,cron:false", "all four released")

			calls = {}
			inform._release_disabled({config = {controller_system = {ntp = false}}})
			assert_eq(table.concat(calls, ","), "", "defaults and a cron-keeping gate touch nothing")

			calls = {}
			inform._release_disabled({config = {controller_system = {cron = false}}})
			assert_eq(table.concat(calls, ","), "cron:false", "cron switched off on its own")

			calls = {}
			inform._release_disabled(nil)
			assert_eq(table.concat(calls, ","), "", "no config at all: nothing released")
			inform._l2guard, inform._dnswatch, inform._sysconf = orig.l2, orig.dw, orig.sc
			inform._guestguard = orig.gg
		end
	},
	{
		name = "inform: an ebtables push builds l2guard on the live AP VAPs and records it; a push without the block changes nothing",
		fn = function()
			local orig = {l2 = inform._l2guard, uci = inform._ucihelper, stderr = io.stderr}
			io.stderr = {write = function() end}
			local reconciled = {}
			inform._l2guard = setmetatable({
				reconcile = function(spec, names) reconciled[#reconciled + 1] = {spec = spec, names = names}; return 3 end,
			}, {__index = orig.l2})
			local live = {"phy0-ap0", "phy1-ap0"}
			inform._ucihelper = setmetatable({ap_ifnames = function() return live end}, {__index = orig.uci})
			local function push(sys_raw, st, conf)
				return pcall(inform.handle_response,
					cjson.encode({_type = "setparam", system_cfg = sys_raw}), st, {config = conf or {}})
			end
			local sys_raw = "ebtables.status=enabled\n"
				.. "ebtables.1.cmd=-t nat -A PREROUTING --in-interface ath0 -d BGA -j DROP\n"
				.. "ebtables.2.cmd=-t broute -A BROUTING --vlan-id 10 -p 802_1Q -j DROP\n"
			local st = sample_state({adopted = true})
			local ok1, err1 = push(sys_raw, st)
			local first = st.l2guard
			live = {}   -- wireless not answering: the recorded names are used
			local ok2, err2 = push(sys_raw, st)
			local ok3, err3 = push("qos.if.1.devname=eth0\n", st)
			local ok4, err4 = push(sys_raw, sample_state({adopted = true}), {l2guard = false})
			inform._l2guard, inform._ucihelper, io.stderr = orig.l2, orig.uci, orig.stderr

			for i, r in ipairs({{ok1, err1}, {ok2, err2}, {ok3, err3}, {ok4, err4}}) do
				assert_true(r[1], "push " .. i .. ": " .. tostring(r[2]))
			end
			assert_true(first.bpdu and first.tagdrop, "both ideas recorded")
			assert_eq(table.concat(first.ifnames, ","), "phy0-ap0,phy1-ap0", "live names recorded")
			assert_eq(table.concat(reconciled[1].names, ","), "phy0-ap0,phy1-ap0", "and enforced")
			assert_eq(table.concat(reconciled[2].names, ","), "phy0-ap0,phy1-ap0",
				"an unanswering wireless falls back to the recorded names")
			assert_eq(#reconciled, 2, "a push without the block, or with l2guard off, does not touch the table")
			assert_true(st.l2guard.bpdu, "and leaves the record alone")
		end
	},
	{
		name = "inform: a guest WLAN's push builds the guest table on its VAPs; a push without one tears it down; a partial push leaves it",
		fn = function()
			local orig = {gg = inform._guestguard, uci = inform._ucihelper, stderr = io.stderr}
			local log = {}
			io.stderr = {write = function(_, s) log[#log + 1] = s end}
			local calls = {}
			inform._guestguard = setmetatable({
				reconcile = function(spec, names) calls[#calls + 1] = {spec = spec, names = names}; return true end,
			}, {__index = orig.gg})
			local asked, live = {}, {"phy0-ap1", "phy1-ap1"}
			inform._ucihelper = setmetatable({
				ap_ifnames = function() return {} end,
				ap_ifnames_for_ssids = function(ssids) asked[#asked + 1] = table.concat(ssids, ","); return live end,
			}, {__index = orig.uci})
			local function push(sys_raw, st, conf)
				return pcall(inform.handle_response,
					cjson.encode({_type = "setparam", system_cfg = sys_raw}), st, {config = conf or {}})
			end
			local f = assert(io.open("tests/fixtures/system_cfg_guest_synth.txt"))
			local guest_raw = f:read("*a"); f:close()
			local no_guest = "wireless.1.devname=ath0\nwireless.1.is_guest=false\nwireless.1.ssid=Home\n"
				.. "ebtables.status=enabled\n"
				.. "ebtables.1.cmd=-t nat -A PREROUTING --in-interface ath0 -d BGA -j DROP\n"
			local st = sample_state({adopted = true})
			local ok1, e1 = push(guest_raw, st)
			local first = st.guest
			live = {}   -- wireless not answering: the recorded names are used
			local ok2, e2 = push(guest_raw, st)
			local second = st.guest
			local ok3, e3 = push("qos.if.1.devname=eth0\n", st)
			local kept = st.guest
			local ok4, e4 = push(no_guest, st)
			local gone = st.guest
			local st2 = sample_state({adopted = true})
			local ok5, e5 = push(guest_raw, st2, {guest_isolation = false})
			inform._guestguard, inform._ucihelper, io.stderr = orig.gg, orig.uci, orig.stderr

			for i, r in ipairs({{ok1, e1}, {ok2, e2}, {ok3, e3}, {ok4, e4}, {ok5, e5}}) do
				assert_true(r[1], "push " .. i .. ": " .. tostring(r[2]))
			end
			assert_eq(asked[1], "Lobby", "the guest WLAN's VAPs are looked up by SSID")
			assert_true(first.enabled, "the restrictions are recorded")
			assert_eq(table.concat(first.ifnames, ","), "phy0-ap1,phy1-ap1", "with the live VAPs")
			assert_eq(table.concat(calls[1].names, ","), "phy0-ap1,phy1-ap1", "and enforced on them")
			assert_true(calls[1].spec.chains.GUESTIN ~= nil, "the GUESTIN chain is handed over")
			assert_nil(first.dropped, "the dropped-rule list is not persisted")
			assert_eq(table.concat(calls[2].names, ","), "phy0-ap1,phy1-ap1",
				"an unanswering wireless falls back to the recorded names")
			assert_eq(kept, second, "a partial push leaves the record alone")
			assert_eq(#calls, 3, "a partial push does not touch the table; the guest-less push does")
			assert_nil(calls[3].spec, "a full push without a guest WLAN tears the table down")
			assert_nil(gone, "and forgets the record")
			assert_nil(st2.guest, "guest_isolation off: nothing recorded")
			assert_eq(#calls, 3, "and nothing built")
			assert_true(not table.concat(log):find("l2guard: unrecognised", 1, true),
				"the guest rules are not reported as unknown l2guard shapes")
		end
	},
	{
		name = "inform: a portal guest WLAN without a portal URL is restricted and says it is not redirected",
		fn = function()
			local orig = {gg = inform._guestguard, uci = inform._ucihelper, stderr = io.stderr}
			local log = {}
			io.stderr = {write = function(_, s) log[#log + 1] = s end}
			local spec
			inform._guestguard = {reconcile = function(s) spec = s; return true end}
			inform._ucihelper = setmetatable({
				ap_ifnames = function() return {} end,
				ap_ifnames_for_ssids = function() return {"phy0-ap1"} end,
			}, {__index = orig.uci})
			local raw = "wireless.1.devname=ath1\nwireless.1.is_guest=true\nwireless.1.ssid=Lobby\n"
				.. "ebtables.status=enabled\n"
				.. "ebtables.1.cmd=-t nat -N GUESTIN -P DROP\n"
				.. "ebtables.2.cmd=-t nat -N GUESTOUT -P ACCEPT\n"
				.. "ebtables.3.cmd=-t nat -A PREROUTING --in-interface ath1 -j GUESTIN\n"
				.. "ebtables.4.cmd=-t nat -A POSTROUTING --out-interface ath1 -j GUESTOUT\n"
			local st = sample_state({adopted = true})
			local ok, err = pcall(inform.handle_response,
				cjson.encode({_type = "setparam", system_cfg = raw}), st, {config = {}})
			inform._guestguard, inform._ucihelper, io.stderr = orig.gg, orig.uci, orig.stderr
			assert_true(ok, tostring(err))
			assert_true(spec and spec.portal, "the portal is noticed")
			assert_eq(spec.chains.GUESTIN.policy, "accept", "its default-deny is not applied")
			assert_contains(table.concat(log), "no usable redirector.url", "and the log says so")
		end
	},
	{
		name = "inform: _guest_resync rebuilds when the guest VAPs changed, never on an empty answer",
		fn = function()
			local orig = {gg = inform._guestguard, uci = inform._ucihelper, time = inform._time,
				save = inform._state.save, stderr = io.stderr}
			io.stderr = {write = function() end}
			local rebuilt = {}
			inform._guestguard = {reconcile = function(_, names) rebuilt[#rebuilt + 1] = table.concat(names, ",") end}
			inform._state.save = function() end
			local live = {"phy0-ap1"}
			inform._ucihelper = {ap_ifnames_for_ssids = function() return live end}
			local now = 9000
			inform._time = function() return now end
			inform._guest_next = 0
			local st = {guest = {enabled = true, ssids = {"Lobby"}, ifnames = {"phy0-ap1"}}}
			local same = inform._guest_resync(st, {})
			live = {"phy0-ap1", "phy1-ap1"}
			now = now + 61
			local gated = inform._guest_resync(st, {config = {guest_isolation = false}})
			local changed = inform._guest_resync(st, {})
			live = {}
			now = now + 61
			local empty = inform._guest_resync(st, {})
			local off = inform._guest_resync({guest = {enabled = false}}, {})
			inform._guestguard, inform._ucihelper, inform._time, inform._state.save, io.stderr =
				orig.gg, orig.uci, orig.time, orig.save, orig.stderr
			inform._guest_next = 0
			assert_false(same, "unchanged")
			assert_false(gated, "switched off")
			assert_true(changed, "a new guest VAP rebuilds")
			assert_eq(rebuilt[1], "phy0-ap1,phy1-ap1", "on the new list")
			assert_false(empty, "an empty answer leaves it alone")
			assert_eq(#rebuilt, 1, "one rebuild")
			assert_false(off, "nothing enforced, nothing to resync")
		end
	},
	{
		name = "inform: _hairpin_resync checks once a minute, whether or not the ebtables block was pushed",
		fn = function()
			local orig = {l2 = inform._l2guard, time = inform._time}
			local calls = 0
			inform._l2guard = {reconcile_hairpin = function() calls = calls + 1; return 1 end}
			local now = 5000
			inform._time = function() return now end
			inform._hairpin_next = 0
			local first = inform._hairpin_resync()
			now = now + 10
			local too_soon = inform._hairpin_resync()
			now = now + 60
			inform._hairpin_resync()
			inform._l2guard = {}
			now = now + 60
			local absent = inform._hairpin_resync()
			inform._l2guard, inform._time = orig.l2, orig.time
			inform._hairpin_next = 0
			assert_eq(first, 1, "first tick checks")
			assert_eq(too_soon, 0, "rate-limited")
			assert_eq(calls, 2, "checked again after a minute")
			assert_eq(absent, 0, "a module without it is tolerated")
		end
	},
	{
		name = "inform: _usteer_filter_resync rebuilds once a minute only when wanted-ness or the VAPs change",
		fn = function()
			local orig = {u = inform._usteer, time = inform._time, live = inform._l2guard_live_ifnames}
			local builds, wanted, live = {}, true, {"phy0-ap0"}
			inform._usteer = {
				filter_wanted = function() return wanted end,
				reconcile_filter = function(names) builds[#builds + 1] = table.concat(names, " ") end,
			}
			inform._l2guard_live_ifnames = function() return live end
			local now = 9000
			inform._time = function() return now end
			inform._usteer_filter_next, inform._usteer_filter_built = 0, nil
			local r = {}
			local function step(dt) now = now + dt; r[#r + 1] = inform._usteer_filter_resync() end
			step(0)                        -- 1 builds
			step(10)                       -- 2 rate-limited
			step(60)                       -- 3 unchanged: no rebuild
			live = {"phy0-ap0", "phy1-ap0"}
			step(60)                       -- 4 VAP added: rebuild
			live = {}
			step(60)                       -- 5 wireless not answering: leave it
			live = {"phy0-ap0", "phy1-ap0"}
			wanted = false
			step(60)                       -- 6 usteer stopped: remove
			step(60)                       -- 7 still stopped: nothing
			inform._usteer, inform._time, inform._l2guard_live_ifnames = orig.u, orig.time, orig.live
			inform._usteer_filter_next, inform._usteer_filter_built = 0, nil
			assert_eq(table.concat(builds, "|"), "phy0-ap0|phy0-ap0 phy1-ap0|", "built, extended, removed")
			assert_true(r[1] and not r[2] and not r[3] and r[4] and not r[5] and r[6] and not r[7],
				"returns whether it rebuilt")
		end
	},
	{
		name = "inform: _l2guard_resync rebuilds once a minute when the VAP list changed, never on an empty answer",
		fn = function()
			local orig = {l2 = inform._l2guard, uci = inform._ucihelper, time = inform._time,
				save = inform._state.save, stderr = io.stderr}
			io.stderr = {write = function() end}
			local rebuilt, saves = {}, 0
			inform._l2guard = {reconcile = function(_, names) rebuilt[#rebuilt + 1] = table.concat(names, ",") end}
			inform._state.save = function() saves = saves + 1 end
			local live = {"phy0-ap0"}
			inform._ucihelper = {ap_ifnames = function() return live end}
			local now = 5000
			inform._time = function() return now end
			inform._l2guard_next = 0
			local st = {l2guard = {bpdu = true, tagdrop = true, ifnames = {"phy0-ap0"}}}

			local same = inform._l2guard_resync(st, {})
			live = {"phy0-ap0", "phy0-ap1"}
			now = now + 10
			local too_soon = inform._l2guard_resync(st, {})
			now = now + 60
			local gated = inform._l2guard_resync(st, {config = {l2guard = false}})
			local changed = inform._l2guard_resync(st, {})
			live = {}
			now = now + 60
			local empty = inform._l2guard_resync(st, {})
			local off = inform._l2guard_resync({l2guard = {bpdu = false, tagdrop = false, ifnames = {}}}, {})

			inform._l2guard, inform._ucihelper, inform._time, inform._state.save, io.stderr =
				orig.l2, orig.uci, orig.time, orig.save, orig.stderr
			inform._l2guard_next = 0

			assert_false(same, "unchanged list: nothing")
			assert_false(too_soon, "rate-limited")
			assert_false(gated, "l2guard switched off: nothing")
			assert_true(changed, "a new VAP rebuilds")
			assert_eq(rebuilt[1], "phy0-ap0,phy0-ap1", "on the new list")
			assert_eq(table.concat(st.l2guard.ifnames, ","), "phy0-ap0,phy0-ap1", "which is recorded")
			assert_eq(saves, 1, "and saved")
			assert_false(empty, "an empty answer is 'not up', not 'no VAPs'")
			assert_eq(#rebuilt, 1, "so the table is left alone")
			assert_false(off, "nothing enforced, nothing to resync")
		end
	},
	{
		name = "inform: a factory reset, from the controller or reset-inform, forgets the controller's leftovers",
		fn = function()
			local orig = {l2 = inform._l2guard, sc = inform._sysconf, at = inform._airtime,
				mtime = inform._state_mtime, load = inform._state.load}
			local l2calls, crons, atf, gcalls = {}, {}, {}, {}
			local orig_gg = inform._guestguard
			inform._l2guard = {reconcile = function(spec, names) l2calls[#l2calls + 1] = {spec = spec, n = #names} end}
			inform._guestguard = {reconcile = function(spec) gcalls[#gcalls + 1] = tostring(spec) end}
			inform._sysconf = {apply_cron = function(c) crons[#crons + 1] = c end}
			inform._airtime = {set_enabled = function(on) atf[#atf + 1] = on end}

			-- 1. The controller's setdefault.
			local ok, err = pcall(inform.handle_response, '{"_type":"setdefault"}',
				sample_state({adopted = true, l2guard = {bpdu = true, tagdrop = true, ifnames = {"x"}}}),
				{config = {}})

			-- 2. An out-of-process reset-inform, seen through the state-file
			-- reload, while the loop is on a controller's 300 s interval.
			local loop = {base_interval = 10, interval = 300, backoff = 300}
			inform._state_mtime = function() return "reset" end
			inform._state.load = function() return {adopted = false} end
			inform._reload_if_changed(
				sample_state({adopted = true, l2guard = {bpdu = true, tagdrop = true, ifnames = {"x"}}}),
				{config = {}}, "before", loop)
			-- 3. A reload that stays adopted forgets nothing, and neither does
			-- one that finds a device that was never adopted (a set-inform
			-- while pending).
			local kept = {base_interval = 10, interval = 300, backoff = 300}
			inform._state.load = function() return {adopted = true} end
			inform._reload_if_changed(sample_state({adopted = true}), {config = {}}, "before", kept)
			inform._state.load = function() return {adopted = false} end
			inform._reload_if_changed(sample_state({adopted = false}), {config = {}}, "before", kept)

			inform._l2guard, inform._sysconf, inform._state_mtime, inform._state.load =
				orig.l2, orig.sc, orig.mtime, orig.load
			inform._airtime = orig.at
			inform._guestguard = orig_gg

			assert_true(ok, tostring(err))
			assert_eq(table.concat(gcalls, ","), "nil,nil", "the guest table is torn down on both paths")
			assert_eq(#l2calls, 2, "the l2guard table is torn down on both paths, and only those")
			-- A controller that switched Airtime Fairness off no longer does.
			assert_eq(#atf, 2, "airtime fairness goes back to the kernel default on both paths")
			assert_true(atf[1] and atf[2], "on, i.e. airtime_flags 3")
			assert_nil(l2calls[1].spec, "with nothing to enforce, which only deletes the table")
			assert_nil(l2calls[2].spec, "on the reset-inform path too")
			assert_eq(#crons, 2, "the controller's cron block is removed on both paths")
			assert_false(crons[1].enabled, "by applying a disabled cron block")
			assert_eq(loop.interval, 10, "reset-inform puts the loop back on its own cadence")
			assert_eq(loop.backoff, 10, "and its backoff with it")
			assert_eq(kept.interval, 300, "a reload that stays adopted keeps the controller's")
		end
	},
	{
		name = "inform: after a reset-inform, a failing inform backs off from the device's own cadence",
		fn = function()
			-- The loop is on a controller's 300 s noop interval when an SSH
			-- reset-inform lands, and the controller turns the next inform
			-- away: the retries must not wait 300 s each.
			local orig = {
				build_json = inform.build_json, build_packet = inform.build_packet,
				http_post = inform.http_post, mtime = inform._state_mtime,
				load = inform._state.load, rrm = inform._rrm_tick, stderr = io.stderr,
			}
			io.stderr = {write = function() end}
			inform._state_mtime = function() return "reset" end
			inform._state.load = function() return {adopted = false, inform_url = "http://unifi:8080/inform"} end
			inform._rrm_tick = function() return false end
			inform.build_json = function() return "{}" end
			inform.build_packet = function() return "pkt" end
			inform.http_post = function() return nil, "HTTP 400" end

			local ctx = {base_interval = 10, interval = 300, backoff = 300, last_mtime = "before"}
			local ok, wait = pcall(inform._tick,
				sample_state({adopted = true, inform_url = "http://unifi:8080/inform"}), {config = {}}, nil, ctx)

			io.stderr = orig.stderr
			inform.build_json, inform.build_packet, inform.http_post, inform._state_mtime,
				inform._state.load, inform._rrm_tick =
				orig.build_json, orig.build_packet, orig.http_post, orig.mtime, orig.load, orig.rrm

			assert_true(ok, tostring(wait))
			assert_eq(wait, 20, "doubled from 10 s, not held at the forgotten 300 s")
		end
	},
	{
		name = "inform: the ebtables block is recognised, bar add_vlan.status",
		fn = function()
			local orig = inform._unhandled
			local u = dofile("src/unifi/unhandled.lua")
			u._reset(false)
			inform._unhandled = u
			inform._report_dropped_keys("system_cfg",
				"ebtables.status=enabled\nebtables.add_vlan.status=disabled\n"
					.. "ebtables.1.cmd=-t nat -A PREROUTING --in-interface ath0 -d BGA -j DROP\n",
				require("unifi.recognized").RECOGNIZED_SYSTEM_CFG)
			inform._unhandled = orig
			assert_nil(u.entry("system_cfg", "ebtables.status"), "the gate is read")
			assert_nil(u.entry("system_cfg", "ebtables.<n>.cmd"), "the rules are read")
			assert_not_nil(u.entry("system_cfg", "ebtables.add_vlan.status"), "add_vlan.status is not")
		end
	},
	{
		name = "inform: a changed provisioning setting forgets the cfgversion so the controller re-sends",
		fn = function()
			local orig = inform._state.save
			local saved = 0
			inform._state.save = function() saved = saved + 1 end
			local st = {adopted = true, cfgversion = "abc"}
			local cfg = {config = {l2guard = true, system_ntp = true}}
			assert_false(inform._reprovision_on_settings_change(st, cfg), "first run only records")
			assert_eq(st.cfgversion, "abc", "kept")
			assert_false(inform._reprovision_on_settings_change(st, cfg), "unchanged")
			assert_eq(saved, 1, "nothing to save the second time")
			cfg.config.sta_events = false
			assert_false(inform._reprovision_on_settings_change(st, cfg), "not a provisioning option")
			cfg.config.l2guard = false
			assert_true(inform._reprovision_on_settings_change(st, cfg), "changed")
			assert_eq(st.cfgversion, "", "cfgversion forgotten")
			local pending = {adopted = false, cfgversion = "", provision_sig = "old"}
			assert_false(inform._reprovision_on_settings_change(pending, cfg), "not adopted: nothing to ask for")

			-- An upgrade that changes what a push writes asks again too: from a
			-- signature recorded before generations existed...
			local old = {}
			for _, k in ipairs(inform.PROVISION_OPTIONS) do old[#old + 1] = k .. "=" .. tostring(cfg.config[k]) end
			local upgraded = {adopted = true, cfgversion = "abc", provision_sig = table.concat(old, ";")}
			assert_true(inform._reprovision_on_settings_change(upgraded, cfg), "a release before generations")
			assert_eq(upgraded.cfgversion, "", "cfgversion forgotten")
			-- ...and from an older generation.
			local gen = inform.PROVISION_GENERATION
			local older = {adopted = true, cfgversion = "abc"}
			inform.PROVISION_GENERATION = gen - 1
			inform._reprovision_on_settings_change(older, cfg)
			inform.PROVISION_GENERATION = gen
			assert_true(inform._reprovision_on_settings_change(older, cfg), "a new provisioning generation")
			assert_eq(older.cfgversion, "", "cfgversion forgotten")
			inform._state.save = orig
		end
	},
	{
		name = "inform: a changed plugin set or plugin file forgets the cfgversion; no plugins leaves the signature alone",
		fn = function()
			local orig_save, orig_plugins = inform._state.save, inform._plugins
			inform._state.save = function() end
			local fp = ""
			inform._plugins = {fingerprint = function() return fp end}
			local cfg = {config = {l2guard = true}}
			local none = inform._provision_signature(cfg)
			assert_eq(none:find("plugins=", 1, true), nil, "no plugin: nothing added to the signature")

			local st = {adopted = true, cfgversion = "abc"}
			inform._reprovision_on_settings_change(st, cfg)
			fp = "ft:123"
			assert_true(inform._reprovision_on_settings_change(st, cfg), "a plugin enabled")
			assert_eq(st.cfgversion, "", "cfgversion forgotten")
			st.cfgversion = "abc"
			assert_false(inform._reprovision_on_settings_change(st, cfg), "unchanged")
			fp = "ft:456"
			assert_true(inform._reprovision_on_settings_change(st, cfg), "the plugin's source changed")
			st.cfgversion = "abc"
			fp = ""
			assert_true(inform._reprovision_on_settings_change(st, cfg), "the plugin removed")
			assert_eq(st.cfgversion, "", "so its options leave the WLANs")

			inform._plugins = {fingerprint = function() error("boom") end}
			assert_eq(inform._provision_signature(cfg), none, "a failing fingerprint is not a change")
			inform._state.save, inform._plugins = orig_save, orig_plugins
		end
	},
	{
		name = "inform: the VLANs of private pre-shared keys reach the network plan, and the WiFi pass gets it",
		fn = function()
			local sys = "aaa.1.devname=ath0\naaa.1.ssid=ouf-ppsk\naaa.1.wpa=2\n"
				.. "aaa.1.wpa.key.1.mgmt=WPA-PSK\naaa.1.wpa.psk=basepass123\n"
				.. "aaa.1.wpa.psk_file.status=enabled\n"
				.. "aaa.1.wpa.psk_file.1.psk=keydefault1\n"
				.. "aaa.1.wpa.psk_file.2.psk=keyvlan40a\naaa.1.wpa.psk_file.2.vlanid=40\n"
				.. "aaa.1.wpa.1.pairwise=CCMP\naaa.1.br.devname=br0\n"
				.. "wireless.1.devname=ath0\nwireless.1.ssid=ouf-ppsk\nwireless.1.parent=radio0\n"
			local orig = {nm = inform._netmodel, uci = inform._ucihelper, us = inform._usteer, stderr = io.stderr}
			io.stderr = {write = function() end}
			inform._usteer = {set_enabled = function() return true end}
			local asked, given
			local plan = {bridge = {name = "br-lan", ports = {}}, mgmt = {iface = "lan", device = "br-lan.1"},
				vlan_ifaces = {[40] = "openuf_v40"}, net_for_bridge = {br0 = "lan"}, vlans = {}}
			inform._netmodel = {
				backend = function() return "vlan_filtering" end,
				parse = function() return {vids = {}, bridge_vid = {}} end,
				converge = function(_, _, _, _, opts) asked = opts.key_vids return false, plan, "unchanged" end,
			}
			inform._ucihelper = setmetatable({apply_config = function(_, _, opts) given = opts and opts.netmodel end},
				{__index = orig.uci})
			local ok, err = pcall(inform.handle_response, cjson.encode({_type = "setparam",
				mgmt_cfg = "cfgversion=k\n", system_cfg = sys}),
				sample_state({adopted = true}), {config = {}})
			inform._netmodel, inform._ucihelper, inform._usteer, io.stderr = orig.nm, orig.uci, orig.us, orig.stderr
			assert_true(ok, tostring(err))
			assert_true(asked and asked[40], "the key's VLAN is handed to netmodel")
			assert_nil(asked and asked[1], "a key without a VLAN adds none")
			assert_eq(given, plan, "the WiFi pass joins the plan that carries it")
		end
	},
	{
		name = "inform: a network plan netmodel refuses stops the WiFi pass and is not reported applied",
		fn = function()
			local f = assert(io.open("tests/fixtures/system_cfg_10_6_vlans.txt", "r"))
			local sys = f:read("*a")
			f:close()
			local orig = {nm = inform._netmodel, uci = inform._ucihelper, stderr = io.stderr}
			io.stderr = {write = function() end}
			local wifi = 0
			inform._netmodel = {
				backend = function() return "vlan_filtering" end,
				parse = function() return {vids = {}, bridge_vid = {}} end,
				converge = function() return false, nil, "rejected" end,
			}
			inform._ucihelper = setmetatable({apply_config = function() wifi = wifi + 1 end},
				{__index = orig.uci})
			local st = sample_state({adopted = true, cfgversion = "good", cfgversion_effective = "good"})
			inform.handle_response(cjson.encode({_type = "setparam",
				mgmt_cfg = "cfgversion=bad\n", system_cfg = sys}), st, {config = {}})
			inform._netmodel, inform._ucihelper, io.stderr = orig.nm, orig.uci, orig.stderr
			assert_eq(wifi, 0, "no WiFi attached to networks that were not built")
			assert_eq(st.cfgversion_effective, "good", "the refused push is not reported applied")
		end
	},
	{
		name = "inform: an exception in the per-port VLAN pass is a failed push",
		fn = function()
			local f = assert(io.open("tests/fixtures/system_cfg_10_6_vlans.txt", "r"))
			local sys = f:read("*a")
			f:close()
			local orig = {nm = inform._netmodel, sv = inform._switchvlan, uci = inform._ucihelper,
				stderr = io.stderr}
			io.stderr = {write = function() end}
			inform._netmodel = {backend = function() return "bridges" end}
			inform._ucihelper = setmetatable({apply_config = function() end}, {__index = orig.uci})
			inform._switchvlan = setmetatable({
				apply = function() error("switch exploded") end,
				restore = function() error("switch exploded") end,
				dsa_members = function() return {} end,
			}, {__index = orig.sv})
			local st = sample_state({adopted = true, cfgversion = "good", cfgversion_effective = "good"})
			inform.handle_response(cjson.encode({_type = "setparam",
				mgmt_cfg = "cfgversion=next\n", system_cfg = sys}), st, {config = {}})
			inform._netmodel, inform._switchvlan, inform._ucihelper, io.stderr =
				orig.nm, orig.sv, orig.uci, orig.stderr
			assert_eq(st.cfgversion_effective, "good", "not reported applied")
		end
	},
	{
		name = "inform: an undecryptable answer does not hold a network rollback off",
		fn = function()
			local orig = {
				build_json = inform.build_json, build_packet = inform.build_packet,
				http_post = inform.http_post, parse_packet = inform.parse_packet,
				reload = inform._reload_if_changed, rrm = inform._rrm_tick,
				nm = inform._netmodel, stderr = io.stderr,
			}
			io.stderr = {write = function() end}
			local seen = {}
			inform._netmodel = {check = function(_, ok) seen[#seen + 1] = ok return nil end}
			inform._reload_if_changed = function(_, _, last) return last end
			inform._rrm_tick = function() return false end
			inform.build_json = function() return "{}" end
			inform.build_packet = function() return "pkt" end
			inform.http_post = function() return "garbage" end
			inform.parse_packet = function() error("bad magic") end
			local ctx = {interval = 10, backoff = 10}
			local st = sample_state({adopted = true, netmodel_pending = {fp = "x"}})
			inform._tick(st, {}, nil, ctx)
			inform.build_packet = function() error("no key") end
			inform._tick(st, {}, nil, ctx)
			io.stderr = orig.stderr
			inform.build_json, inform.build_packet, inform.http_post, inform.parse_packet,
				inform._reload_if_changed, inform._rrm_tick, inform._netmodel =
				orig.build_json, orig.build_packet, orig.http_post, orig.parse_packet,
				orig.reload, orig.rrm, orig.nm
			assert_eq(#seen, 2, "the window is judged on both ticks")
			assert_eq(seen[1], false, "a 200 with an unreadable body is not the controller answering")
			assert_eq(seen[2], false, "nor is an inform that could not be built")
		end
	},
	{
		name = "inform: device-level bandsteering block parses as captured (prefer_5g, equal, off)",
		fn = function()
			-- Captured on 10.4.57 2026-09-27 (upstream) with wifi_caps 0xC
			-- claimed, two dual-band WLANs, and the device's Band Steering set
			-- to each mode.
			local pairs_blk = "bandsteering.1.status=enabled\n"
				.. "bandsteering.1.vap.1.devname=ath1\nbandsteering.1.vap.2.devname=ath3\n"
				.. "bandsteering.2.status=enabled\n"
				.. "bandsteering.2.vap.1.devname=ath0\nbandsteering.2.vap.2.devname=ath2\n"
			local on = inform._parse_bandsteering_system_cfg("# bandsteering\n"
				.. "bandsteering.status=enabled\nbandsteering.mode=prefer_5g\n" .. pairs_blk)
			assert_true(on.enabled, "prefer_5g is enabled")
			assert_eq(on.mode, "prefer_5g", "mode read")
			local eq = inform._parse_bandsteering_system_cfg(
				"bandsteering.status=enabled\nbandsteering.mode=equal\n" .. pairs_blk)
			assert_true(eq.enabled, "first line of the blob is read too")
			assert_eq(eq.mode, "equal", "equal read")
			local off = inform._parse_bandsteering_system_cfg(
				"# bandsteering\nbandsteering.status=disabled\n")
			assert_false(off.enabled, "off is disabled")
			assert_nil(off.mode, "and carries no mode")
			assert_nil(inform._parse_bandsteering_system_cfg("wireless.1.devname=ath0\n"),
				"no block (bit not claimed) is nil, not off")
			-- A pair's own status line is not the device's.
			assert_nil(inform._parse_bandsteering_system_cfg(pairs_blk),
				"bandsteering.<n>.status is not bandsteering.status")
		end
	},
	{
		name = "inform: device Band Steering prefer_5g steers; off, absent and equal do not; equal logs once",
		fn = function()
			local provision = require("openwrt.provision")
			provision._warned_bandsteering_mode = false
			local dbs = provision.device_band_steering
			local out = with_stderr(function()
				assert_true(dbs({enabled = true, mode = "prefer_5g"}), "prefer_5g steers")
				assert_false(dbs({enabled = false}), "off")
				assert_false(dbs(nil), "no block")
				assert_false(dbs({enabled = true, mode = "equal"}), "equal is not faked as prefer_5g")
			end)
			assert_contains(out, '"equal" is not supported', "equal is reported")
			local again = with_stderr(function() dbs({enabled = true, mode = "equal"}) end)
			assert_eq(again, "", "once")
			provision._warned_bandsteering_mode = false
		end
	},
	{
		name = "inform: handle_response adds the device Band Steering setting to the per-WLAN toggle",
		fn = function()
			local provision = require("openwrt.provision")
			local orig_set, orig_uci = inform._usteer.set_enabled, inform._ucihelper
			local enabled, applied
			inform._usteer.set_enabled = function(e) enabled = e end
			inform._ucihelper = {apply_config = function(_, _, opts) applied = opts end}
			local function push(wlan_bs, device_blk)
				enabled, applied = nil, nil
				local sys_cfg = "aaa.1.ssid=openuf-test\naaa.1.wpa=2\n"
					.. "wireless.1.ssid=openuf-test\nwireless.1.parent=radio0\n"
					.. "wireless.1.no2ghz_oui=" .. wlan_bs .. "\n" .. device_blk
				local resp = ('{"_type":"setparam","system_cfg":"%s"}')
					:format(sys_cfg:gsub("\n", "\\n"))
				inform.handle_response(resp, sample_state(), {net = {lan_cpueth = "eth0"}})
				return enabled, applied and applied.band_steering_active
			end
			local pf = "bandsteering.status=enabled\nbandsteering.mode=prefer_5g\n"
			local off = "bandsteering.status=disabled\n"
			local eq = "bandsteering.status=enabled\nbandsteering.mode=equal\n"
			local ok, err = pcall(function()
				local e, a = push("disabled", pf)
				assert_true(e, "device prefer_5g alone runs usteer's band steering")
				assert_true(a, "and forces 802.11k/v through apply_config")
				e, a = push("enabled", off)
				assert_true(e and a, "device off does not override a WLAN's own Band Steering")
				assert_false(push("disabled", off), "device off, WLANs off: none")
				assert_false(push("disabled", ""), "no block: per-WLAN only")
				with_stderr(function()
					assert_false(push("disabled", eq), "equal adds nothing")
				end)
				assert_true(push("enabled", eq), "equal leaves per-WLAN steering")
			end)
			inform._usteer.set_enabled, inform._ucihelper = orig_set, orig_uci
			provision._warned_bandsteering_mode = false
			if not ok then error(err, 0) end
		end
	},
	{
		name = "inform: the device bandsteering status/mode are recognised, its pairs are not",
		fn = function()
			local recognized = require("unifi.recognized")
			local out = with_stderr(function()
				inform._debug_dropped_keys = true
				inform._report_dropped_keys("system_cfg",
					"bandsteering.status=enabled\nbandsteering.mode=prefer_5g\n"
					.. "bandsteering.1.status=enabled\nbandsteering.1.vap.1.devname=ath1\n",
					recognized.RECOGNIZED_SYSTEM_CFG)
				inform._debug_dropped_keys = false
			end)
			assert_contains(out, "2 dropped key(s)", "only the pair lines are dropped")
			assert_contains(out, "bandsteering.<n>.status x1", "a pair's status is not read")
			assert_nil(out:find("bandsteering.mode", 1, true), "mode is read")
		end
	},
	{
		name = "inform: while the controller has LEDs off, a relit LED is undone once a minute",
		fn = function()
			local calls, done = led_recorder()
			local orig = {
				build_json = inform.build_json, build_packet = inform.build_packet,
				http_post = inform.http_post, parse_packet = inform.parse_packet,
				handle_response = inform.handle_response, time = inform._time,
				reload = inform._reload_if_changed, rrm = inform._rrm_tick,
			}
			local t = 1000
			inform._time = function() return t end
			inform._reload_if_changed = function(_, _, last) return last end
			inform._rrm_tick = function() return false end
			inform.build_json = function() return "{}" end
			inform.build_packet = function() return "pkt" end
			inform.http_post = function() return "body" end
			inform.parse_packet = function() return '{"_type":"noop"}' end
			inform.handle_response = function() return false end
			local ok, err = pcall(function()
				local function reasserts()
					local n = 0
					for _, c in ipairs(calls) do if c[1] == "reassert" then n = n + 1 end end
					return n
				end
				local ctx = {interval = 10, backoff = 10}
				local st = {inform_url = "http://unifi:8080/inform", led_enabled = false}
				inform._tick(st, {led = "power:blue"}, nil, ctx)
				assert_eq(reasserts(), 1, "checked on the first heartbeat")
				t = t + 10
				inform._tick(st, {led = "power:blue"}, nil, ctx)
				assert_eq(reasserts(), 1, "not again within the minute")
				t = t + inform.LED_CHECK_INTERVAL
				st.locating = true
				inform._tick(st, {led = "power:blue"}, nil, ctx)
				assert_eq(reasserts(), 2, "again after it")
				assert_eq(calls[#calls][2], "power:blue", "sparing the LED Locate is blinking")

				local on = {inform_url = "http://unifi:8080/inform", led_enabled = true}
				t = t + inform.LED_CHECK_INTERVAL
				inform._tick(on, nil, nil, {interval = 10, backoff = 10})
				assert_eq(reasserts(), 2, "never while the LEDs are on")
			end)
			inform.build_json, inform.build_packet, inform.http_post, inform.parse_packet,
				inform.handle_response, inform._time, inform._reload_if_changed, inform._rrm_tick =
				orig.build_json, orig.build_packet, orig.http_post, orig.parse_packet,
				orig.handle_response, orig.time, orig.reload, orig.rrm
			done()
			if not ok then error(err, 0) end
		end
	},
	{
		name = "inform: netdev LEDs re-pointed in UCI are re-pointed on the running LEDs too",
		fn = function()
			local calls, done = led_recorder()
			local orig_nm, orig_err = inform._netmodel, io.stderr
			local logged = {}
			io.stderr = {write = function(_, m) logged[#logged + 1] = m end}
			local change = {sysfs = "green:lan", from = "switch.1", to = "br-lan.1"}
			inform._netmodel = {reconcile_leds = function() return {change} end}
			local ok, err = pcall(function()
				inform._follow_bridge_leds()
				assert_eq(calls[1][1], "repoint", "the running LEDs follow")
				assert_eq(calls[1][2][1], change, "with netmodel's changes")
				assert_true(table.concat(logged):find("green:lan follows the bridge: switch.1 -> br-lan.1", 1, true) ~= nil,
					"and it is logged")
				inform._netmodel = {reconcile_leds = function() return {} end}
				inform._follow_bridge_leds()
				assert_eq(#calls, 1, "nothing changed, nothing to repoint")
				inform._netmodel = {reconcile_leds = function() error("uci missing") end}
				inform._follow_bridge_leds()
				assert_eq(#calls, 1, "a failure is logged, not raised")
			end)
			inform._netmodel, io.stderr = orig_nm, orig_err
			done()
			if not ok then error(err, 0) end
		end
	},
	{
		name = "inform: a pushed unifi.key keys the sibling exchange; a full push without it removes it",
		fn = function()
			local path = os.tmpname()
			os.remove(path)
			local sib = require("openwrt.siblings")
			local orig = {stderr = io.stderr, file = inform._sibling_key_file}
			io.stderr = {write = function() end}
			inform._sibling_key_file = path
			local function push(raw)
				return pcall(inform.handle_response,
					cjson.encode({_type = "setparam", system_cfg = raw}),
					sample_state({adopted = true}), {config = {}})
			end
			local KEY = "0123456789abcdef0123456789abcdef"
			local ok1, e1 = push("unifi.idp=enabled\nunifi.key=" .. KEY .. "\n")
			local after_key = sib.read_key(path)
			local ok2 = push("radio.1.name=wifi0\n")
			local after_partial = sib.read_key(path)
			local ok3 = push("ebtables.status=disabled\n")
			local after_full = sib.read_key(path)
			inform._sibling_key_file, io.stderr = orig.file, orig.stderr
			os.remove(path)
			assert_true(ok1 and ok2 and ok3, tostring(e1))
			assert_eq(after_key, sib.derive_key(KEY), "the derived key is kept")
			assert_eq(after_partial, after_key, "a partial push leaves it alone")
			assert_nil(after_full, "a full push without unifi.key (IDP off) removes it")
		end
	},
	{
		name = "inform: SNMP is told whether the push was a full one",
		fn = function()
			local orig = {snmp = inform._snmp, stderr = io.stderr}
			io.stderr = {write = function() end}
			local seen = {}
			inform._snmp = {apply = function(_, _, full) seen[#seen + 1] = full; return false end}
			local function push(raw)
				pcall(inform.handle_response, cjson.encode({_type = "setparam", system_cfg = raw}),
					sample_state({adopted = true}), {config = {}})
			end
			push("radio.1.name=wifi0\n")
			push("ebtables.status=disabled\nradio.1.name=wifi0\n")
			inform._snmp, io.stderr = orig.snmp, orig.stderr
			assert_eq(seen[1], false, "no ebtables.status: partial")
			assert_eq(seen[2], true, "ebtables.status: full")
		end
	},
	{
		name = "inform: the daemon's own save is not an external change; an external one keeps the live identity",
		fn = function()
			local path = os.tmpname()
			local orig_file = inform._state._state_file
			inform._state._state_file = path
			local st = sample_state({adopted = true, netmask = "255.255.255.0", transient = "kept"})
			local last = inform._state_mtime(path)
			inform._state.save(st)
			st.transient = "still here"   -- an in-memory value the save did not hold
			last = inform._reload_if_changed(st, {config = {}}, last)
			local after_own = st.transient
			-- syswrapper's reset-inform: defaults, no identity at all.
			local f = io.open(path, "w")
			f:write('{"adopted":false,"cfgversion":"x"}')
			f:close()
			local orig_fw, orig_sync = inform._firewall, inform._sync_bootstrap_account
			inform._firewall = {reconcile = function() end}
			inform._sync_bootstrap_account = function() end
			local orig_forget = inform._forget_controller
			inform._forget_controller = function() end
			inform._reload_if_changed(st, {config = {}}, last)
			inform._firewall, inform._sync_bootstrap_account = orig_fw, orig_sync
			inform._forget_controller = orig_forget
			inform._state._state_file = orig_file
			os.remove(path)
			assert_eq(after_own, "still here", "our own save is not re-read over the live table")
			assert_false(st.adopted, "the external write is loaded")
			assert_eq(st.netmask, "255.255.255.0", "netmask kept")
			assert_eq(st.mac, "aa:bb:cc:dd:ee:ff", "mac kept")
			assert_eq(st.ip, "192.168.1.100", "ip kept")
			assert_eq(st.hostname, "testap", "hostname kept")
		end
	},
	{
		name = "inform: a push that raises half-way never reports (or saves) its cfgversion",
		fn = function()
			local orig = {parse = inform._parse_wifi_system_cfg, save = inform._state.save,
				fw = inform._firewall, stderr = io.stderr}
			io.stderr = {write = function() end}
			local saved = {}
			inform._state.save = function(s) saved[#saved + 1] = s.cfgversion end
			inform._firewall = {reconcile = function() end}
			inform._parse_wifi_system_cfg = function() error("boom") end
			local st = sample_state({adopted = true, cfgversion = "old", cfgversion_effective = "old"})
			local ok = pcall(inform.handle_response, cjson.encode({_type = "setparam",
				mgmt_cfg = "cfgversion=new\n", blocked_sta = "00:00:5e:00:53:01",
				system_cfg = "radio.1.name=wifi0\n"}), st, {config = {}})
			inform._parse_wifi_system_cfg, inform._state.save = orig.parse, orig.save
			inform._firewall, io.stderr = orig.fw, orig.stderr
			assert_false(ok, "the push raised")
			assert_eq(st.cfgversion, "old", "the old version is still reported")
			assert_true(#saved >= 1, "a step saved state on the way")
			for _, v in ipairs(saved) do assert_eq(v, "old", "and never with the new version") end
		end
	},
	{
		name = "inform: a mgmt_cfg-only push records its cfgversion",
		fn = function()
			local orig_save = inform._state.save
			inform._state.save = function() end
			local st = sample_state({adopted = true, cfgversion = "old"})
			inform.handle_response(cjson.encode({_type = "setparam", mgmt_cfg = "cfgversion=new\n"}),
				st, {config = {}})
			inform._state.save = orig_save
			assert_eq(st.cfgversion, "new", "nothing to apply: taken as is")
		end
	},
	{
		name = "inform: a failed build_json still judges the network plan's rollback window",
		fn = function()
			local orig = {build_json = inform.build_json, reload = inform._reload_if_changed,
				rrm = inform._rrm_tick, check = inform._netmodel_check, stderr = io.stderr}
			io.stderr = {write = function() end}
			inform._reload_if_changed = function(_, _, last) return last end
			inform._rrm_tick = function() return false end
			inform.build_json = function() error("payload broke") end
			local checked = {}
			inform._netmodel_check = function(_, _, ok) checked[#checked + 1] = ok; return "rolled_back" end
			local ok, wait = pcall(inform._tick, sample_state(), nil, nil, {interval = 10, backoff = 10})
			inform.build_json, inform._reload_if_changed = orig.build_json, orig.reload
			inform._rrm_tick, inform._netmodel_check, io.stderr = orig.rrm, orig.check, orig.stderr
			assert_true(ok, tostring(wait))
			assert_eq(checked[1], false, "judged as a tick that reached nobody")
			assert_eq(wait, 5, "rolled back: inform again soon")
		end
	},
	{
		name = "inform: a raising tick is logged and backed off, never the end of the loop",
		fn = function()
			local orig = {tick = inform._tick, check = inform._netmodel_check, stderr = io.stderr}
			local log = {}
			io.stderr = {write = function(_, s) log[#log + 1] = s end}
			local checks = 0
			inform._netmodel_check = function() checks = checks + 1 end
			inform._tick = function() error("boom") end
			local ctx = {}
			local waits = {}
			for i = 1, 6 do waits[i] = inform._loop_once({}, nil, nil, ctx) end
			inform._tick = function() return 10 end
			local after = inform._loop_once({}, nil, nil, ctx)
			inform._tick, inform._netmodel_check, io.stderr = orig.tick, orig.check, orig.stderr
			assert_eq(table.concat(waits, ","), "5,10,20,40,60,60", "backed off, capped")
			assert_eq(after, 10, "a good tick: its own wait")
			assert_eq(ctx.tick_errors, 0, "and the count reset")
			assert_eq(checks, 6, "the rollback deadline checked on every failed tick")
			assert_contains(table.concat(log), "tick failed: ", "logged")
		end
	},
	{
		name = "inform: lock2ap is recorded only once apply_config succeeded, and cleared by a full push without WLANs",
		fn = function()
			local orig = {uci = inform._ucihelper, usteer = inform._usteer, save = inform._state.save,
				stderr = io.stderr}
			io.stderr = {write = function() end}
			inform._state.save = function() end
			inform._usteer = {set_enabled = function() end}
			local fail = true
			inform._ucihelper = setmetatable({apply_config = function()
				if fail then error("hostapd config failed") end
			end}, {__index = orig.uci})
			local raw = "aaa.1.ssid=x\naaa.1.wpa=2\naaa.1.wpa.key.1.mgmt=WPA-PSK\naaa.1.devname=ath0\n"
				.. "wireless.1.ssid=x\nwireless.1.parent=radio0\nwireless.1.devname=ath0\n"
				.. "macacl.status=enabled\nmacacl.1.status=enabled\nmacacl.1.devname=ath0\n"
				.. "macacl.1.acl.status=enabled\nmacacl.1.acl.policy=deny\n"
				.. "macacl.1.acl.1.status=enabled\nmacacl.1.acl.1.mac=00:00:5e:00:53:21\n"
				.. "macacl.1.acl.1.type=lock2ap\n"
			local st = sample_state({adopted = true})
			local function push(r)
				pcall(inform.handle_response, cjson.encode({_type = "setparam", system_cfg = r}),
					st, {config = {}})
			end
			push(raw)
			local after_fail = st.lock2ap
			fail = false
			push(raw)
			local after_ok = st.lock2ap and table.concat(st.lock2ap, " ")
			push("radio.1.name=wifi0\n")                      -- partial, no WLAN keys
			local after_partial = st.lock2ap and table.concat(st.lock2ap, " ")
			push("ebtables.status=disabled\n")                -- full, no WLAN at all
			local after_full = st.lock2ap
			inform._ucihelper, inform._usteer, inform._state.save = orig.uci, orig.usteer, orig.save
			io.stderr = orig.stderr
			assert_nil(after_fail, "a failed apply announces nothing as denied")
			assert_eq(after_ok, "00:00:5e:00:53:21", "recorded once applied")
			assert_eq(after_partial, "00:00:5e:00:53:21", "a partial push leaves it")
			assert_nil(after_full, "a full push with no WLAN clears it")
		end
	},
	{
		name = "inform: a radio policy or hwassign change in LuCI asks for a fresh push",
		fn = function()
			local orig = inform._state.save
			inform._state.save = function() end
			local cfg = {config = {}, radio = {na = {htmode_max = "HE80", acs_exclude_dfs = true}},
				hwassign = {"radio0", "radio1"}}
			local st = {adopted = true, cfgversion = "abc"}
			inform._reprovision_on_settings_change(st, cfg)
			local same = inform._reprovision_on_settings_change(st,
				{config = {}, radio = {na = {acs_exclude_dfs = true, htmode_max = "HE80"}},
					hwassign = {"radio0", "radio1"}})
			cfg.radio.na.htmode_max = "HE40"
			local policy = inform._reprovision_on_settings_change(st, cfg)
			local v1 = st.cfgversion
			st.cfgversion = "def"
			cfg.hwassign = {"radio1"}
			local hw = inform._reprovision_on_settings_change(st, cfg)
			inform._state.save = orig
			assert_false(same, "the same policy, keys in another order: nothing")
			assert_true(policy, "a narrower width cap: ask again")
			assert_eq(v1, "", "cfgversion forgotten")
			assert_true(hw, "a different set of radios: ask again")
		end
	},
	{
		name = "inform: HTTP 503 (busy, 11.x load shedding) backs off to the longest wait at once",
		fn = function()
			local orig = {build_json = inform.build_json, build_packet = inform.build_packet,
				http_post = inform.http_post, reload = inform._reload_if_changed,
				rrm = inform._rrm_tick, stderr = io.stderr}
			io.stderr = {write = function() end}
			inform._reload_if_changed = function(_, _, last) return last end
			inform._rrm_tick = function() return false end
			inform.build_json = function() return "{}" end
			inform.build_packet = function() return "pkt" end
			inform.http_post = function() return nil, "HTTP 503" end
			local st = {adopted = true, inform_url = "http://unifi:8080/inform"}
			local first = inform._tick(st, nil, nil, {interval = 10, backoff = 10})
			local slow = inform._tick(st, nil, nil, {interval = 120, backoff = 120})
			inform.build_json, inform.build_packet, inform.http_post = orig.build_json,
				orig.build_packet, orig.http_post
			inform._reload_if_changed, inform._rrm_tick, io.stderr = orig.reload, orig.rrm, orig.stderr
			assert_eq(first, 60, "no fast retry: the cap on the first 503")
			assert_eq(slow, 120, "never faster than the controller's own interval")
		end
	},
	{
		name = "inform packet: every heartbeat applies the speed limits after build_json, not without it",
		fn = function()
			local orig = {sh = inform._shaper_resync, rl = inform._reload_if_changed, rrm = inform._rrm_tick,
				bj = inform.build_json, bp = inform.build_packet}
			local order = {}
			inform._shaper_resync = function() order[#order + 1] = "shaper" end
			inform._reload_if_changed = function(_, _, last) return last end
			inform._rrm_tick = function() return false end
			inform.build_json = function() order[#order + 1] = "build_json"; return "{}" end
			inform.build_packet = function() error("stop here") end
			local ok, err = pcall(function()
				with_stderr(function() inform._tick({}, nil, nil, {interval = 10}) end)
				assert_eq(table.concat(order, ","), "build_json,shaper", "on the stations it just listed")
				order = {}
				inform.build_json = function() error("no payload") end
				with_stderr(function() inform._tick({}, nil, nil, {interval = 10}) end)
				assert_eq(#order, 0, "no fresh listing: nothing applied")
			end)
			inform._shaper_resync, inform._reload_if_changed, inform._rrm_tick, inform.build_json,
				inform.build_packet = orig.sh, orig.rl, orig.rrm, orig.bj, orig.bp
			if not ok then error(err, 0) end
		end
	},
	{
		name = "inform: the walled garden resolves in the background, rebuilds on a change, keeps what a lost name had",
		fn = function()
			local wg = inform._walledgarden
			local orig = {exec = wg._exec, rf = wg._read_file, rm = wg._remove, gg = inform._guestguard,
				time = inform._time, save = inform._state.save}
			local cmds, files, lives = {}, {}, {}
			wg._exec = function(c) if c:sub(-1) == "&" then cmds[#cmds + 1] = c end return 0 end
			wg._read_file = function(p) return files[p] end
			wg._remove = function(p) files[p] = nil end
			wg._round = nil
			inform._guestguard = setmetatable({reconcile = function(_, _, live)
				lives[#lives + 1] = live
				return true
			end}, {__index = orig.gg})
			local now = 1000
			inform._time = function() return now end
			inform._state.save = function() end
			inform._guest_wg_next, inform._guest_wg_sig = 0, nil
			local ans = function(name, ip) return "@@ " .. name .. "\nName:\t" .. name .. "\nAddress: " .. ip .. "\n" end
			local ok, err = pcall(function()
				local st = {guest = {enabled = true, ssids = {"Lobby"}, ifnames = {"phy0-ap1"},
					wg_allowed = {"a.example"}, wg_restricted = {"r.example"}}}
				inform._guest_wg_tick(st, {})
				assert_eq(#cmds, 1, "the push's names start one background round")
				assert_eq(#lives, 0, "and nothing is rebuilt before DNS has answered")
				now = now + 10
				inform._guest_wg_tick(st, {})
				assert_eq(#cmds, 1, "a heartbeat while it runs launches nothing and waits for nothing")
				files[wg.OUT_PREFIX .. "1000"] = ans("a.example", "198.51.100.20") .. ans("r.example", "198.51.100.30") .. "@end\n"
				now = now + 10
				inform._guest_wg_tick(st, {})
				assert_eq(#lives, 1, "the answer rebuilds the guest table once")
				assert_eq(lives[1].garden.allowed[1], "198.51.100.20", "allowed address")
				assert_eq(lives[1].garden.restricted[1], "198.51.100.30", "restricted address")
				assert_eq(st.guest_wg_ips.allowed["a.example"][1], "198.51.100.20", "kept in state")
				assert_eq(inform._guest_wg_next, now + inform.GUEST_WG_FALLBACK,
					"the next lookup waits for the controller's cron job, an hour at most")
				now = now + 10
				inform._guest_wg_tick(st, {})
				assert_eq(#cmds, 1, "a repeat of the same names asks nothing")
				-- A reboot: the table comes back from state before any lookup.
				local boot = inform._guest_live({guest_wg_ips = st.guest_wg_ips})
				assert_eq(boot.garden.allowed[1], "198.51.100.20", "rebuilt from state.json")
				-- The controller's ten-minute cron job.
				files[wg.REQUEST_FILE] = tostring(now) .. "\n"
				now = now + 600
				files[wg.REQUEST_FILE] = tostring(now) .. "\n"
				inform._guest_wg_tick(st, {})
				assert_eq(#cmds, 2, "its request starts the next round")
				files[wg.OUT_PREFIX .. string.format("%.0f", now)] = ans("a.example", "198.51.100.20") .. "@end\n"
				now = now + 10
				local msg = with_stderr(function() inform._guest_wg_tick(st, {}) end)
				assert_eq(#lives, 1, "r.example did not resolve: the chains are not rebuilt")
				assert_eq(st.guest_wg_ips.restricted["r.example"][1], "198.51.100.30", "it keeps the last address")
				assert_contains(msg, "keeping the last 1 address", "said")
				assert_eq(inform._guest_wg_next, now + wg.RETRY, "and comes back in two minutes, not an hour")
				-- The controller stops pushing r.example.
				st.guest.wg_restricted = {}
				inform._guest_wg_tick(st, {})
				assert_eq(#lives, 2, "a removed name is dropped from the table at once")
				assert_nil(next(st.guest_wg_ips.restricted), "and from state")
				st.guest.wg_allowed = {}
				inform._guest_wg_tick(st, {})
				assert_nil(st.guest_wg_ips, "no names at all: no garden state")
				assert_eq(#lives, 3, "and the table is rebuilt without it")
				st.guest_wg_ips = nil
				st.guest.wg_allowed = {"a.example"}
				inform._guest_wg_tick(st, {guest_isolation = false})
				local n = #cmds
				inform._guest_wg_tick(st, {config = {guest_isolation = false}})
				assert_eq(#cmds, n, "guest_isolation off: no lookups")
			end)
			wg._exec, wg._read_file, wg._remove, wg._round = orig.exec, orig.rf, orig.rm, nil
			inform._guestguard, inform._time, inform._state.save = orig.gg, orig.time, orig.save
			inform._guest_wg_next, inform._guest_wg_sig = 0, nil
			if not ok then error(err, 0) end
		end
	},
}
