-- Tests for src/openwrt/wlansched.lua's one-BSS bring-up (set_bss, used by
-- guest selfrun): the BSS's VLAN netdevs come back up with it.
-- Run from project root: lua tests/run_tests.lua

OPENUF_TEST_MODE = true
local ws = require("openwrt.wlansched")

local function with_mocks(fn)
	local saved = {run = ws._run_cmd, popen = ws._popen, read = ws._read_file}
	local ok, err = pcall(fn)
	ws._run_cmd, ws._popen, ws._read_file = saved.run, saved.popen, saved.read
	if not ok then error(err, 0) end
end

return {
	{
		name = "wlansched: vlan_ifaces reads the netdevs out of the BSS's vlan_file",
		fn = function() with_mocks(function()
			local path
			local text = "20 phy0-ap0-20\n30 phy0-ap0-30\n"
			ws._read_file = function(p) path = p; return text end
			assert_eq(table.concat(ws.vlan_ifaces("phy0-ap0"), " "), "phy0-ap0-20 phy0-ap0-30")
			assert_eq(path, "/var/run/hostapd-phy0-ap0.vlan", "ap.uc's path")
			text = "# x\n\n20 a;reboot\nphy0 0 x\n 40\tphy0-ap0-40 extra\n"
			assert_eq(table.concat(ws.vlan_ifaces("phy0-ap0"), " "), "phy0-ap0-40",
				"a bad name, a line not starting with a vid and a comment are skipped")
			text = ""
			assert_eq(#ws.vlan_ifaces("phy0-ap0"), 0, "empty file")
			text = nil
			assert_eq(#ws.vlan_ifaces("phy0-ap0"), 0, "no file")
		end) end
	},
	{
		name = "wlansched: set_bss without VLANs is one link up, then the beacon",
		fn = function() with_mocks(function()
			ws._read_file = function() return nil end   -- no vlan_file
			local cmds, cli = {}, {}
			ws._run_cmd = function(c) cmds[#cmds + 1] = c; return 0 end
			ws._popen = function(c) cli[#cli + 1] = c; return "OK\n" end
			assert_true(ws.set_bss("phy0-ap0", true), "up")
			assert_eq(table.concat(cmds, " | "), "ip link set dev phy0-ap0 up 2>/dev/null")
			assert_eq(cli[1], "hostapd_cli -i phy0-ap0 raw STOP_AP 2>/dev/null")
			assert_eq(cli[2], "hostapd_cli -i phy0-ap0 update_beacon 2>/dev/null")
		end) end
	},
	{
		name = "wlansched: set_bss brings a BSS's VLAN netdevs up with it, hostapd held across",
		fn = function() with_mocks(function()
			local links = {["phy0-ap0"] = false, ["phy0-ap0-20"] = false, ["phy0-ap0-30"] = false}
			local vlan_file = "20 phy0-ap0-20\n30 phy0-ap0-30\n"
			local refuse = {}
			ws._read_file = function(p)
				if p == "/var/run/hostapd-phy0-ap0.vlan" then return vlan_file end
				local n = p:match("^/sys/class/net/(.-)/flags$")
				if links[n] == nil then return nil end
				return links[n] and "0x1003\n" or "0x1002\n"
			end
			local cmds = {}
			ws._run_cmd = function(c)
				cmds[#cmds + 1] = c
				-- Every "ip link set dev X up|down" in the line, in order, as the shell would.
				for n, how in c:gmatch("ip link set dev (%S+) (%a+)") do
					if links[n] ~= nil and not refuse[n] then links[n] = (how == "up") end
				end
				return 0
			end
			local cli = {}
			ws._popen = function(c) cli[#cli + 1] = c; return "OK\n" end
			assert_true(ws.set_bss("phy0-ap0", true), "up")
			assert_eq(#cmds, 1, "one shell")
			assert_eq(cmds[1], "p=$(pidof hostapd); "
				.. "[ -n \"$p\" ] && { (sleep 2; kill -CONT $p) >/dev/null 2>&1 & kill -STOP $p; }; "
				.. "ip link set dev phy0-ap0 up 2>/dev/null; "
				.. "ip link set dev phy0-ap0-20 up 2>/dev/null; "
				.. "ip link set dev phy0-ap0-30 up 2>/dev/null; "
				.. "[ -n \"$p\" ] && kill -CONT $p", "STOP, the BSS, its VLANs, CONT")
			assert_true(links["phy0-ap0-20"] and links["phy0-ap0-30"], "VLANs up")
			assert_eq(#cli, 2, "then the beacon")
			-- One VLAN stays down: the BSS goes down again, retried whole.
			links = {["phy0-ap0"] = false, ["phy0-ap0-20"] = false, ["phy0-ap0-30"] = false}
			refuse = {["phy0-ap0-30"] = true}
			cmds, cli = {}, {}
			assert_false(ws.set_bss("phy0-ap0", true), "a VLAN refused")
			assert_eq(cmds[#cmds], "ip link set dev phy0-ap0 down 2>/dev/null", "BSS down again")
			assert_false(links["phy0-ap0"], "down")
			assert_eq(#cli, 0, "no beacon started")
			-- The BSS itself refuses: nothing to undo.
			refuse = {["phy0-ap0"] = true}
			cmds = {}
			assert_false(ws.set_bss("phy0-ap0", true), "BSS refused")
			assert_eq(#cmds, 1, "no down after")
			-- A vlan_file line whose netdev is gone does not keep the BSS off.
			links = {["phy0-ap0"] = false, ["phy0-ap0-20"] = false}
			refuse = {}
			cli = {}
			assert_true(ws.set_bss("phy0-ap0", true), "stale line skipped")
			assert_eq(#cli, 2, "beacon")
			-- Down needs nothing for the VLANs: mac80211 closes them with the BSS.
			cmds = {}
			assert_true(ws.set_bss("phy0-ap0", false), "down")
			assert_eq(table.concat(cmds, " | "), "ip link set dev phy0-ap0 down 2>/dev/null", "the BSS only")
		end) end
	},
}
