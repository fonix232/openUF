-- Tests for src/announce.lua (packet building and length-field fix).
-- Run from project root: lua tests/run_tests.lua

OPENUF_TEST_MODE = true				-- suppress main loop
local announce = dofile("src/announce.lua")
local tlv = announce._tlv
-- No trie: get_ip remembers nothing across tests, the host's own routes
-- never decide an answer. The fib_trie test points it back.
announce.FIB_TRIE = "/nonexistent/openuf-test-fib_trie"

-- Minimal config for packet building (fixed values for deterministic tests)
local function sample_cfg(overrides)
	local cfg = {
		mac           = {0x24, 0xa4, 0x3c, 0x00, 0xd3, 0xad},
		ip            = {192, 168, 1, 1},
		hostname      = "openUF",
		platform      = "U6IW",
		fw_pre        = "U6IW.",
		fw_ver        = "6.6.55",
		fw_buildtime  = "230801.1200",
		fw_factoryver = "6.5.28",
		version_suffix = "-openUF-0.1",
		uptime        = 100,
		counter       = 1,
	}
	if overrides then
		for k, v in pairs(overrides) do cfg[k] = v end
	end
	return cfg
end

-- Parse a TLV from a binary string at the given byte offset (1-based).
-- Returns type (number), value (binary string), next_offset.
local function parse_tlv(pkt, offset)
	local tlv_type = string.byte(pkt, offset)
	local len_hi   = string.byte(pkt, offset + 1)
	local len_lo   = string.byte(pkt, offset + 2)
	local len      = len_hi * 256 + len_lo
	local value    = pkt:sub(offset + 3, offset + 3 + len - 1)
	return tlv_type, value, offset + 3 + len
end

-- Find a TLV of a given type in the packet body (starting at offset 5)
local function find_tlv(pkt, want_type)
	local offset = 5  -- skip 4-byte outer header
	while offset <= #pkt do
		local tlv_type, value, next = parse_tlv(pkt, offset)
		if tlv_type == want_type then return value end
		if next <= offset then break end  -- guard against infinite loop
		offset = next
	end
	return nil
end

return {
	{
		name = "announce tlv: gen4 converts 0x12345678 big-endian",
		fn = function()
			local t = tlv.gen4(0x12345678)
			assert_eq(#t, 4, "table length")
			assert_eq(t[1], 0x12, "byte 1 (MSB)")
			assert_eq(t[2], 0x34, "byte 2")
			assert_eq(t[3], 0x56, "byte 3")
			assert_eq(t[4], 0x78, "byte 4 (LSB)")
		end
	},
	{
		name = "announce tlv: gen4 converts 256 (0x0100) correctly",
		fn = function()
			local t = tlv.gen4(256)
			assert_eq(t[1], 0x00, "byte 1")
			assert_eq(t[2], 0x00, "byte 2")
			assert_eq(t[3], 0x01, "byte 3")
			assert_eq(t[4], 0x00, "byte 4")
		end
	},
	{
		name = "announce tlv: gen4 converts 0 to all-zero bytes",
		fn = function()
			local t = tlv.gen4(0)
			assert_eq(t[1], 0, "byte 1")
			assert_eq(t[2], 0, "byte 2")
			assert_eq(t[3], 0, "byte 3")
			assert_eq(t[4], 0, "byte 4")
		end
	},
	{
		name = "announce tlv: gen4 converts 0xFFFFFFFF correctly",
		fn = function()
			local t = tlv.gen4(0xFFFFFFFF)
			assert_eq(t[1], 0xFF, "byte 1")
			assert_eq(t[2], 0xFF, "byte 2")
			assert_eq(t[3], 0xFF, "byte 3")
			assert_eq(t[4], 0xFF, "byte 4")
		end
	},
	{
		name = "announce tlv: init creates 3-byte TLV header with correct type",
		fn = function()
			local t = tlv.init(0x0b)
			assert_eq(#t, 3, "table length")
			assert_eq(t[1], 0x0b, "type byte")
			assert_eq(t[2], 0x00, "length high byte (always 0)")
			assert_eq(t[3], 0x00, "length low byte (before finish)")
		end
	},
	{
		name = "announce tlv: catstr appends string as individual bytes",
		fn = function()
			local t = {}
			tlv.catstr(t, "AB")
			assert_eq(#t, 2, "table length")
			assert_eq(t[1], 65, "byte value of 'A'")
			assert_eq(t[2], 66, "byte value of 'B'")
		end
	},
	{
		name = "announce tlv: catstr appends empty string without error",
		fn = function()
			local t = {1, 2}
			tlv.catstr(t, "")
			assert_eq(#t, 2, "table unchanged")
		end
	},
	{
		name = "announce tlv: cattbl appends source bytes to destination",
		fn = function()
			local dst = {0x01, 0x02}
			local src = {0x03, 0x04, 0x05}
			tlv.cattbl(dst, src)
			assert_eq(#dst, 5, "table length after append")
			assert_eq(dst[3], 0x03, "first appended byte")
			assert_eq(dst[4], 0x04, "second appended byte")
			assert_eq(dst[5], 0x05, "third appended byte")
		end
	},
	{
		name = "announce tlv: finish sets length byte and appends TLV to outer packet",
		fn = function()
			local outer = {0x02, 0x06, 0x00, 0x00}
			local rec = tlv.init(0x0b)		-- hostname TLV
			tlv.catstr(rec, "test")			-- 4 bytes of value
			-- rec is now {0x0b, 0x00, 0x00, 116, 101, 115, 116} (7 elements)
			tlv.finish(rec, outer)
			-- finish sets rec[3] = 7 - 3 = 4, then appends all 7 bytes to outer
			assert_eq(#outer, 4 + 7, "outer packet total length")
			assert_eq(outer[5], 0x0b, "TLV type in outer")
			assert_eq(outer[6], 0x00, "TLV length high byte")
			assert_eq(outer[7], 0x04, "TLV length low byte = 4")
			assert_eq(outer[8], 116, "first value byte 't'")
		end
	},
	{
		name = "announce tlv: finish correctly encodes 6-byte value length",
		fn = function()
			local outer = {}
			local rec = tlv.init(0x01)	-- HW addr TLV
			tlv.cattbl(rec, {0x11, 0x22, 0x33, 0x44, 0x55, 0x66})
			tlv.finish(rec, outer)
			-- value length should be 6
			assert_eq(outer[3], 0x06, "value length = 6")
		end
	},
	{
		name = "announce: packet starts with 0x02 0x06 header",
		fn = function()
			local pkt = announce.build_packet(sample_cfg())
			assert_eq(string.byte(pkt, 1), 0x02, "byte 1 = 0x02")
			assert_eq(string.byte(pkt, 2), 0x06, "byte 2 = 0x06")
		end
	},
	{
		name = "announce: length field (bytes 3-4) encodes full 16-bit big-endian length",
		fn = function()
			local pkt = announce.build_packet(sample_cfg())
			local len_hi = string.byte(pkt, 3)
			local len_lo = string.byte(pkt, 4)
			local encoded_len = len_hi * 256 + len_lo
			-- Payload length is total minus the 4-byte header
			assert_eq(encoded_len, #pkt - 4, "encoded length matches actual payload")
		end
	},
	{
		name = "announce: length field high byte is actually used for a >= 256-byte payload",
		fn = function()
			-- The one test that genuinely guards the historical 2-byte-length
			-- regression. The default sample packet is ~154 bytes, so its high
			-- byte is legitimately 0 and the identity `hi*256+lo == #pkt-4`
			-- held even under the original low-byte-only bug -- the previous
			-- version of this test could never catch it. Force the payload
			-- past 256 with a long hostname and pin a NON-ZERO high byte.
			local pkt = announce.build_packet(sample_cfg({
				hostname = string.rep("a", 210),
			}))
			local payload_len = #pkt - 4
			assert_true(payload_len >= 256,
				"fixture sanity: payload crosses the 8-bit boundary (got " .. payload_len .. ")")
			local len_hi = string.byte(pkt, 3)
			local len_lo = string.byte(pkt, 4)
			assert_true(len_hi ~= 0, "high byte non-zero (the original bug zeroed it)")
			assert_eq(len_hi * 256 + len_lo, payload_len,
				"full 16-bit length correctly encoded")
		end
	},
	{
		name = "announce: TLV 0x02 (IP_ADDR) contains MAC then IP bytes",
		fn = function()
			local cfg = sample_cfg()
			local pkt = announce.build_packet(cfg)
			local val = find_tlv(pkt, 0x02)
			assert_not_nil(val, "TLV 0x02 present")
			assert_eq(#val, 10, "TLV 0x02 value = 6 MAC + 4 IP bytes")
			for i = 1, 6 do
				assert_eq(string.byte(val, i), cfg.mac[i], "MAC byte " .. i)
			end
			for i = 1, 4 do
				assert_eq(string.byte(val, 6 + i), cfg.ip[i], "IP byte " .. i)
			end
		end
	},
	{
		name = "announce: TLV 0x01 (HW_ADDR) contains the MAC",
		fn = function()
			local cfg = sample_cfg()
			local pkt = announce.build_packet(cfg)
			local val = find_tlv(pkt, 0x01)
			assert_not_nil(val, "TLV 0x01 present")
			assert_eq(#val, 6, "6-byte MAC")
			for i = 1, 6 do
				assert_eq(string.byte(val, i), cfg.mac[i], "MAC byte " .. i)
			end
		end
	},
	{
		name = "announce: TLV 0x0c (PLATFORM) contains the platform string",
		fn = function()
			local cfg = sample_cfg()
			local pkt = announce.build_packet(cfg)
			local val = find_tlv(pkt, 0x0c)
			assert_not_nil(val, "TLV 0x0c present")
			assert_eq(val, "U6IW", "platform string")
		end
	},
	{
		name = "announce: TLV 0x0b (HOSTNAME) contains the hostname",
		fn = function()
			local pkt = announce.build_packet(sample_cfg())
			local val = find_tlv(pkt, 0x0b)
			assert_not_nil(val, "TLV 0x0b present")
			assert_eq(val, "openUF", "hostname")
		end
	},
	{
		name = "announce: TLV 0x0a (UPTIME) is 4-byte big-endian",
		fn = function()
			local cfg = sample_cfg({uptime = 0x00012345})
			local pkt = announce.build_packet(cfg)
			local val = find_tlv(pkt, 0x0a)
			assert_not_nil(val, "TLV 0x0a present")
			assert_eq(#val, 4, "uptime is 4 bytes")
			assert_eq(string.byte(val, 1), 0x00, "uptime byte 1")
			assert_eq(string.byte(val, 2), 0x01, "uptime byte 2")
			assert_eq(string.byte(val, 3), 0x23, "uptime byte 3")
			assert_eq(string.byte(val, 4), 0x45, "uptime byte 4")
		end
	},
	{
		name = "announce: TLV 0x12 (counter) reflects the counter value",
		fn = function()
			local cfg = sample_cfg({counter = 7})
			local pkt = announce.build_packet(cfg)
			local val = find_tlv(pkt, 0x12)
			assert_not_nil(val, "TLV 0x12 present")
			assert_eq(#val, 4, "counter is 4 bytes")
			assert_eq(string.byte(val, 4), 7, "counter low byte = 7")
		end
	},
	{
		name = "announce: TLV 0x03 (FWVER_VERBOSE) contains platform prefix and version",
		fn = function()
			local pkt = announce.build_packet(sample_cfg())
			local val = find_tlv(pkt, 0x03)
			assert_not_nil(val, "TLV 0x03 present")
			assert_contains(val, "U6IW.", "fw prefix in verbose ver")
			assert_contains(val, "6.6.55", "fw version in verbose ver")
		end
	},
	{
		name = "announce: TLV 0x1b (FWVER_FACTORY) contains factory version string",
		fn = function()
			local pkt = announce.build_packet(sample_cfg())
			local val = find_tlv(pkt, 0x1b)
			assert_not_nil(val, "TLV 0x1b present")
			assert_eq(val, "6.5.28", "factory version string")
		end
	},
	{
		name = "announce: TLV 0x17 (IsDefault) is 1 when not adopted",
		fn = function()
			local pkt = announce.build_packet(sample_cfg({adopted = false}))
			local val = find_tlv(pkt, 0x17)
			assert_not_nil(val, "TLV 0x17 present")
			assert_eq(string.byte(val, 1), 0x01, "IsDefault=1 when not adopted")
		end
	},
	{
		name = "announce: TLV 0x17 (IsDefault) is 0 when adopted",
		fn = function()
			local pkt = announce.build_packet(sample_cfg({adopted = true}))
			local val = find_tlv(pkt, 0x17)
			assert_not_nil(val, "TLV 0x17 present")
			assert_eq(string.byte(val, 1), 0x00, "IsDefault=0 when adopted")
		end
	},
	{
		name = "announce: get_hostname returns the trimmed first line of `hostname`",
		fn = function()
			-- Both sources must be stubbed. get_hostname reads
			-- /proc/sys/kernel/hostname first (OpenWrt has no `hostname`
			-- applet), and on any Linux host -- notably CI -- that file
			-- really exists, so stubbing only _popen tests nothing and the
			-- assertion fails against the runner's own hostname.
			local orig_popen, orig_read = announce._popen, announce._read_file
			announce._read_file = function() return nil end
			announce._popen = function() return "myap\n" end
			local got = announce.get_hostname()

			-- /proc wins when present, and is trimmed the same way.
			announce._read_file = function() return "procap\n" end
			local from_proc = announce.get_hostname()

			announce._popen, announce._read_file = orig_popen, orig_read
			assert_eq(got, "myap", "falls back to `hostname` when /proc has none")
			assert_eq(from_proc, "procap", "/proc/sys/kernel/hostname preferred")
		end
	},
	{
		name = "announce: get_hostname returns nil for empty or failed output",
		fn = function()
			-- Same reason as above: /proc must be stubbed away too, or a
			-- Linux host answers before the empty _popen is ever reached.
			local orig_popen, orig_read = announce._popen, announce._read_file
			announce._read_file = function() return nil end
			announce._popen = function() return "" end
			local empty = announce.get_hostname()
			announce._popen = function() return "   \n" end
			local blank = announce.get_hostname()
			announce._read_file = function() return "  \n" end
			announce._popen = function() return "" end
			local blank_proc = announce.get_hostname()
			announce._popen, announce._read_file = orig_popen, orig_read
			assert_nil(blank_proc, "whitespace-only /proc -> nil, not a blank hostname")
			assert_nil(empty, "empty output -> nil (caller falls back to openUF)")
			assert_nil(blank, "whitespace-only output -> nil")
		end
	},
	{
		name = "announce: get_hostname reads /proc, not just the `hostname` command",
		fn = function()
			-- OpenWrt builds do not necessarily ship a `hostname` applet --
			-- confirmed absent on a real Archer C5 running 25.12.5 -- and the
			-- command-only version then reported every such device to the
			-- controller as "openUF" rather than its real hostname.
			local orig_read, orig_popen = announce._read_file, announce._popen
			local popen_called = false
			announce._read_file = function(path)
				if path == "/proc/sys/kernel/hostname" then return "livingroom-ap\n" end
				return nil
			end
			announce._popen = function() popen_called = true; return "" end
			local got = announce.get_hostname()
			announce._read_file, announce._popen = orig_read, orig_popen
			assert_eq(got, "livingroom-ap", "hostname read from /proc and trimmed")
			assert_false(popen_called, "no process spawned when /proc answers")
		end
	},
	{
		name = "announce: get_hostname falls back to the command, then to nil",
		fn = function()
			local orig_read, orig_popen = announce._read_file, announce._popen
			announce._read_file = function() return nil end
			announce._popen = function() return "fallback-name\n" end
			local via_cmd = announce.get_hostname()
			announce._popen = function() return "" end
			local none = announce.get_hostname()
			announce._read_file, announce._popen = orig_read, orig_popen
			assert_eq(via_cmd, "fallback-name", "command used when /proc is unreadable")
			assert_nil(none, "neither source -> nil, caller falls back to openUF")
		end
	},
	{
		name = "announce: get_ip reads the address off the interface itself",
		fn = function()
			local orig, seen = announce._popen, {}
			announce._popen = function(cmd)
				seen[#seen + 1] = cmd
				if cmd:match("addr show dev eth1") then
					return "    inet 192.0.2.3/24 brd 192.0.2.255 scope global eth1\n"
				end
				return ""
			end
			local ip = announce.get_ip("eth1")
			announce._popen = orig
			assert_not_nil(ip, "address found")
			assert_eq(table.concat(ip, "."), "192.0.2.3", "octets parsed")
			assert_eq(#seen, 1, "no bridge lookup when the port has its own address")
		end
	},
	{
		name = "announce: get_ip asks only the netdev that held the address, until it loses it or the TTL is up",
		fn = function()
			local orig, orig_now = announce._popen, announce._now
			local cmds, bridge_ip = {}, "    inet 192.0.2.3/24 brd 192.0.2.255 scope global br-lan\n"
			announce._popen = function(cmd)
				cmds[#cmds + 1] = cmd
				if cmd:match("readlink /sys/class/net/eth1/master") then
					return "../../../../../virtual/net/br-lan\n"
				end
				if cmd:match("addr show dev br%-lan") then return bridge_ip end
				return ""
			end
			local now = 1000
			announce._now = function() return now end
			announce._ip_holder = nil
			local ok, err = pcall(function()
				announce.get_ip("eth1")
				cmds = {}
				now = now + 10
				assert_eq(table.concat(announce.get_ip("eth1"), "."), "192.0.2.3", "same address")
				assert_eq(#cmds, 1, "one `ip` for the remembered netdev, no walk")
				bridge_ip = ""
				cmds = {}
				assert_nil(announce.get_ip("eth1"), "gone: nil")
				assert_true(#cmds > 1, "and the chain is walked again in the same call")
				bridge_ip = "    inet 192.0.2.4/24 scope global br-lan\n"
				announce.get_ip("eth1")
				now = now + announce.IP_HOLDER_TTL
				cmds = {}
				announce.get_ip("eth1")
				assert_true(#cmds > 1, "after the TTL the chain is walked again")
			end)
			announce._popen, announce._now, announce._ip_holder = orig, orig_now, nil
			if not ok then error(err, 0) end
		end
	},
	{
		name = "announce: get_ip answers from memory while /proc/net/fib_trie is unchanged",
		fn = function()
			-- inform asks every heartbeat; an unchanged trie means no address
			-- was added or removed, so the answer stands without a fork.
			local orig, orig_read, orig_trie = announce._popen, announce._read_file, announce.FIB_TRIE
			local asked, trie, addr = {}, "trie-1", "192.0.2.2"
			announce._popen = function(cmd)
				asked[#asked + 1] = cmd
				if cmd:match("readlink /sys/class/net/eth1/master") then
					return "../../../../../virtual/net/br-lan\n"
				end
				if addr and cmd == "ip -4 addr show dev br-lan" then
					return "    inet " .. addr .. "/24 brd 192.0.2.255 scope global br-lan\n"
				end
				return ""
			end
			announce.FIB_TRIE = "/proc/net/fib_trie"
			announce._read_file = function(path)
				if path == announce.FIB_TRIE then return trie end
				return nil
			end
			announce._ip_holder, announce._last = nil, nil
			local ok, err = pcall(function()
				local first = announce.get_ip("eth1")
				assert_eq(table.concat(first, "."), "192.0.2.2", "walked")
				assert_true(#asked > 1, "the first call walks eth1 to br-lan")
				first[1] = 0  -- the caller's table, not the remembered one
				asked = {}
				for _ = 1, 5 do
					local ip = announce.get_ip("eth1")
					assert_eq(table.concat(ip, "."), "192.0.2.2", "same address")
					ip[1] = 0
				end
				assert_eq(#asked, 0, "no fork while the trie is unchanged")
				announce.get_ip("eth0")
				assert_true(#asked > 0, "another port is not answered from eth1's memory")
				announce.get_ip("eth1")
				asked = {}
				-- A renewal that moved the address changes the trie.
				trie, addr = "trie-2", "192.0.2.5"
				assert_eq(table.concat(announce.get_ip("eth1"), "."), "192.0.2.5", "the new address")
				assert_eq(#asked, 1, "one fork, to the remembered holder")
				-- No address is never remembered: a fork that failed reads the same.
				asked, trie, addr = {}, "trie-3", nil
				assert_nil(announce.get_ip("eth1"), "gone")
				local n = #asked
				assert_nil(announce.get_ip("eth1"), "still gone")
				assert_true(#asked > n, "asked again with the trie unchanged")
				-- An unreadable trie remembers nothing.
				asked, trie, addr = {}, nil, "192.0.2.5"
				announce.get_ip("eth1")
				local m = #asked
				announce.get_ip("eth1")
				assert_eq(#asked, m + 1, "without a trie, every call asks the holder")
			end)
			announce._popen, announce._read_file, announce.FIB_TRIE = orig, orig_read, orig_trie
			announce._ip_holder, announce._last = nil, nil
			if not ok then error(err, 0) end
		end
	},
	{
		name = "announce: get_ip falls back to the bridge when the port has no address",
		fn = function()
			-- The real target layout: lan_cpueth names eth1, but eth1 is a
			-- br-lan member and carries no address -- without the fallback,
			-- announce broadcasts 192.168.1.1 and inform reports "0.0.0.0".
			local orig = announce._popen
			announce._popen = function(cmd)
				if cmd:match("addr show dev eth1") then return "" end
				if cmd:match("readlink /sys/class/net/eth1/master") then
					return "../../../../../virtual/net/br-lan\n"
				end
				if cmd:match("addr show dev br%-lan") then
					return "    inet 192.0.2.3/24 brd 192.0.2.255 scope global br-lan\n"
				end
				return ""
			end
			local ip = announce.get_ip("eth1")
			announce._popen = orig
			assert_not_nil(ip, "bridge address found via master symlink")
			assert_eq(table.concat(ip, "."), "192.0.2.3", "bridge octets parsed")
		end
	},
	{
		name = "announce: get_ip follows a VLAN trunk through its tagged child to the bridge",
		fn = function()
			-- The normal swconfig layout: eth0 (trunk) -> eth0.1 (tagged) ->
			-- br-lan (address). lan_cpueth has to name the TRUNK so a pushed
			-- VLAN 20 becomes eth0.20 and not eth0.1.20 -- so the trunk itself
			-- is neither addressed nor bridged. Confirmed on a real
			-- TL-WDR3500, where this reported ip 0.0.0.0 on every inform.
			local orig = announce._popen
			announce._popen = function(cmd)
				if cmd:match("addr show dev eth0%.1") or cmd:match("addr show dev eth0 ") then
					return ""   -- neither the trunk nor the tagged child is addressed
				end
				if cmd:match("readlink /sys/class/net/eth0/master") then return "" end
				if cmd:match("ls %-d /sys/class/net/eth0%.") then
					return "/sys/class/net/eth0.1\n"
				end
				if cmd:match("readlink /sys/class/net/eth0%.1/master") then
					return "../../../../../virtual/net/br-lan\n"
				end
				if cmd:match("addr show dev br%-lan") then
					return "    inet 192.0.2.2/24 brd 192.0.2.255 scope global br-lan\n"
				end
				return ""
			end
			local ip = announce.get_ip("eth0")
			announce._popen = orig
			assert_not_nil(ip, "address found two hops away")
			assert_eq(table.concat(ip, "."), "192.0.2.2", "trunk -> tagged child -> bridge")
		end
	},
	{
		name = "announce: get_ip returns nil when neither port nor bridge has an address",
		fn = function()
			local orig = announce._popen
			announce._popen = function() return "" end
			local unbridged = announce.get_ip("eth1")
			announce._popen = function(cmd)
				if cmd:match("readlink") then
					return "../../../../../virtual/net/br-lan\n"
				end
				return ""
			end
			local bridged = announce.get_ip("eth1")
			announce._popen = orig
			assert_nil(unbridged, "no address and no bridge -> nil")
			assert_nil(bridged, "bridge exists but has no address -> nil")
		end
	},
	{
		name = "announce: the IsDefault byte follows the adopted flag",
		fn = function()
			-- 0x17 is IsDefault: 1 = unadopted (factory default), 0 = adopted.
			-- The entry point never passed `adopted`, so this byte said
			-- "factory default" for the life of the process however long ago
			-- the device was adopted, and the controller's Discover list said
			-- so too. _refresh now re-reads it from state.json each tick.
			local un = announce.build_packet(sample_cfg())
			local ad = announce.build_packet(sample_cfg({adopted = true}))
			assert_eq(find_tlv(un, 0x17), string.char(0x01), "unadopted -> 1")
			assert_eq(find_tlv(ad, 0x17), string.char(0x00), "adopted -> 0")
		end
	},
	{
		name = "announce: _refresh re-reads uptime, ip and the adopted flag each tick",
		fn = function()
			-- Everything the packet carries that can change while the
			-- broadcaster runs. Before this the packet was frozen at the
			-- values read at startup: uptime counted seconds since the DAEMON
			-- started rather than since boot, and the IP stayed whatever the
			-- interface had at boot -- wrong after a DHCP renewal or a
			-- controller-pushed static address.
			local orig_read, orig_popen, orig_state =
				announce._read_file, announce._popen, announce._state
			announce._read_file = function(path)
				if path == "/proc/uptime" then return "864000.42 1700000.00\n" end
				if path == "/proc/sys/kernel/hostname" then return "ap2\n" end
				if path == "/sys/class/net/lan1/address" then return "aa:bb:cc:dd:ee:ff\n" end
				return nil
			end
			announce._popen = function(cmd)
				if cmd:find("^ip ") then return "inet 10.0.9.7/24 brd 10.0.9.255 scope global lan1\n" end
				return ""
			end
			announce._state = {load = function() return {adopted = true} end}

			local cfg = sample_cfg({iface = "lan1", uptime = 30, adopted = false})
			announce._refresh(cfg)
			announce._read_file, announce._popen, announce._state =
				orig_read, orig_popen, orig_state

			assert_eq(cfg.uptime, 864000, "uptime is seconds since BOOT, not since daemon start")
			assert_eq(cfg.hostname, "ap2", "hostname is re-read")
			assert_true(cfg.adopted, "the adopted flag is re-read from state.json")
			assert_eq(table.concat(cfg.ip, "."), "10.0.9.7", "the live address wins over the boot one")
		end
	},
	{
		name = "announce: _refresh keeps the previous value when a source cannot be read",
		fn = function()
			-- A proc file that is missing, or a state module that cannot be
			-- found, must not blank a field that was correct a second ago.
			local orig_read, orig_popen, orig_state =
				announce._read_file, announce._popen, announce._state
			announce._read_file = function() return nil end
			announce._popen = function() return "" end
			announce._state = {load = function() error("no state file") end}

			local cfg = sample_cfg({iface = "lan1", uptime = 30, adopted = true,
				hostname = "ap2", ip = {10, 0, 9, 7}})
			announce._refresh(cfg)
			announce._read_file, announce._popen, announce._state =
				orig_read, orig_popen, orig_state

			assert_eq(cfg.uptime, 30, "uptime keeps the counted value")
			assert_eq(cfg.hostname, "ap2", "hostname is kept")
			assert_true(cfg.adopted, "the adopted flag is kept, not reset to false")
			assert_eq(table.concat(cfg.ip, "."), "10.0.9.7", "the ip is kept")
		end
	},
	{
		name = "announce: the version suffix has exactly one definition",
		fn = function()
			-- It used to be written out in build_packet and again in the entry
			-- point, so the short/verbose strings could drift from what the
			-- daemon actually announced.
			local cfg = sample_cfg()
			cfg.version_suffix = nil     -- pairs() cannot deliver a nil override
			local pkt = announce.build_packet(cfg)
			assert_true(find_tlv(pkt, 0x16):find(announce.VERSION_SUFFIX, 1, true) ~= nil,
				"the default suffix is M.VERSION_SUFFIX")
		end
	},
	{
		name = "announce: a v1 probe gets the announce's TLVs under a v1 header",
		fn = function()
			local cfg = sample_cfg()
			local reply = announce.probe_reply(cfg, string.char(0x01, 0x00, 0x00, 0x00))
			assert_not_nil(reply, "v1 probe answered")
			assert_eq(reply:byte(1), 0x01, "v1 version byte")
			assert_eq(reply:byte(2), 0x00, "v1 command byte")
			local plen = reply:byte(3) * 256 + reply:byte(4)
			assert_eq(plen, #reply - 4, "length field covers the TLVs")
			assert_eq(reply:sub(5), announce.build_packet(cfg):sub(5),
				"same TLVs as the periodic announce")
			assert_eq(find_tlv(reply, 0x01), string.char(0x24, 0xa4, 0x3c, 0x00, 0xd3, 0xad),
				"hardware address present")
		end
	},
	{
		name = "announce: only the exact v1 probe is answered",
		fn = function()
			local cfg = sample_cfg()
			assert_true(announce.probe_reply(cfg, string.char(0x02, 0x00, 0x00, 0x00)) == nil,
				"v2 probe ignored, as a UCG Fiber does")
			assert_true(announce.probe_reply(cfg, announce.build_packet(cfg)) == nil,
				"another device's announce ignored")
			assert_true(announce.probe_reply(cfg, string.char(0x01, 0x00, 0x00)) == nil,
				"short datagram ignored")
			assert_true(announce.probe_reply(cfg, "") == nil, "empty datagram ignored")
		end
	},
	{
		name = "announce: serve hands a probe to the probe handler, which replies to its source",
		fn = function()
			local cfg = sample_cfg()
			local now = 0
			local queue = {
				{string.char(0x02, 0x00, 0x00, 0x00), "198.51.100.33", 51170},
				{string.char(0x01, 0x00, 0x00, 0x00), "198.51.100.33", 57989},
			}
			local sent = {}
			local listener = {
				receivefrom = function()
					local d = table.remove(queue, 1)
					return d[1], d[2], d[3]
				end,
				sendto = function(_, data, ip, port)
					sent[#sent + 1] = {data = data, ip = ip, port = port}
					return #data
				end,
			}
			local fake_socket = {
				gettime = function() return now end,
				select = function(r, _, t)
					if #queue > 0 then return {r[1]} end
					now = now + t
					return {}
				end,
			}
			announce.serve(fake_socket, {{sock = listener, fn = announce.probe_handler(cfg)}}, 10)
			assert_eq(#sent, 1, "one reply, for the v1 probe only")
			assert_eq(sent[1].ip, "198.51.100.33", "to the prober's address")
			assert_eq(sent[1].port, 57989, "to the prober's source port")
			assert_eq(sent[1].data, announce.probe_reply(cfg, string.char(1, 0, 0, 0)),
				"the v1 reply")
			assert_eq(now, 10, "returns once the interval is spent")
		end
	},
	{
		name = "announce: probes are answered only with discovery_replies on (and l2_announce)",
		fn = function()
			-- Answering them made the UniFi app treat the APs as standalone
			-- devices and ask for their own login (2026-10-03).
			assert_false(announce.answers_probes({}), "default: off")
			assert_false(announce.answers_probes({l2_announce = true}), "l2_announce alone: off")
			assert_true(announce.answers_probes({l2_announce = true, discovery_replies = true}), "both: on")
			assert_false(announce.answers_probes({l2_announce = false, discovery_replies = true}),
				"no l2_announce: off")
			local config = require("config")
			for _, o in ipairs(config.OPTIONS) do
				if o[1] == "discovery_replies" then
					assert_eq(o[3], false, "the shipped default is off")
				end
			end
		end
	},
	{
		name = "announce: the sibling exchange sends v3 always and v5 with a key, and logs refusals once",
		fn = function()
			local sib = require("openwrt.siblings")
			local log = {}
			local real = io.stderr
			io.stderr = {write = function(_, s) log[#log + 1] = s end}
			announce._sib_logged = {}
			local cfg = {identity_mac = "00:00:5e:00:53:01", model = "U6IW"}
			local key = sib.derive_key("0123456789abcdef0123456789abcdef")
			local none = announce.sibling_packets(sib, cfg, {}, {"00:00:5e:00:53:21"}, nil, 1000)
			local both = announce.sibling_packets(sib, cfg, {}, {"00:00:5e:00:53:21"}, key, 1000)
			local store = {}
			local v6 = "oUFs" .. string.char(6) .. none[1]:sub(6)
			announce.sibling_receive(sib, store, v6, "00:00:5e:00:53:09", 1000, key)
			announce.sibling_receive(sib, store, v6, "00:00:5e:00:53:09", 1000, key)
			local ok5 = announce.sibling_receive(sib, store, both[2], "00:00:5e:00:53:09", 1000, key)
			io.stderr = real
			announce._sib_logged = {}
			assert_eq(#none, 1, "no key: one packet")
			assert_eq(none[1]:byte(5), 3, "v3")
			assert_eq(#both, 2, "a key: two")
			assert_eq(both[2]:byte(5), 5, "the second one v5")
			assert_true(ok5, "a v5 sibling is heard")
			local text = table.concat(log)
			local _, n = text:gsub("version 6", "")
			assert_eq(n, 1, "an unknown version is logged once")
			assert_contains(text, "no site key", "locks with no key to send them under: logged")
		end
	},
	{
		name = "announce: das_tick binds aaa.radius.dad.port while a plan exists, closes it when the plan empties",
		fn = function()
			local orig = announce._read_file
			local text = nil
			announce._read_file = function() return text end
			local opened, closed, ports = 0, 0, {}
			local function open(_, port, what)
				opened = opened + 1
				ports[#ports + 1] = port
				assert_contains(what, "DAS", "named")
				return {close = function() closed = closed + 1 end}
			end
			local ds, cfg = {}, {das_file = "/x/das.json"}
			announce.das_tick(ds, cfg, nil, open)
			local none = opened
			text = '[{"port": 3801, "secret": "h", "clients": [{"cidr": "192.0.2.1/32", "secret": "s"}]}]'
			announce.das_tick(ds, cfg, nil, open)
			local after_plan = opened
			announce.das_tick(ds, cfg, nil, open)
			local same = opened
			local plan_len = #cfg.das_plan
			-- The controller moves the dispatcher: rebound on the new port.
			text = '[{"port": 3801, "secret": "h", "listen": 13799, '
				.. '"clients": [{"cidr": "192.0.2.1/32", "secret": "s"}]}]'
			announce.das_tick(ds, cfg, nil, open)
			text = "[]"
			announce.das_tick(ds, cfg, nil, open)
			announce._read_file = orig
			assert_eq(none, 0, "no plan: nothing bound")
			assert_eq(after_plan, 1, "a plan: bound")
			assert_eq(same, 1, "unchanged: not bound again")
			assert_eq(plan_len, 1, "the plan the handler answers from")
			assert_eq(table.concat(ports, ","), "3799,13799", "3799 by default, then the pushed port")
			assert_eq(closed, 2, "the old port closed, then the plan emptied: closed")
			assert_nil(ds.sock, "and forgotten")
			assert_eq(#cfg.das_plan, 0, "an empty plan")
		end
	},
}
