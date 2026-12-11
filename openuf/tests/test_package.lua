-- Consistency between the package's pieces: the files the Makefile installs,
-- the copies the ASU first-boot script embeds, and the options the LuCI
-- settings page writes versus the ones the daemon reads.
-- Run from the package directory: lua tests/run_tests.lua

local config = dofile("src/config.lua")

local function read(p)
	local f = assert(io.open(p, "r"), p)
	local s = f:read("*a")
	f:close()
	return s
end

return {
	{
		name = "package: the first-boot script embeds the package's bootstrap service and feed key verbatim",
		fn = function()
			local fb = read("contrib/asu/openuf-firstboot.sh")
			local service = fb:match("cat > /etc/init.d/openuf%-bootstrap <<'SERVICE'\n(.-)\nSERVICE\n")
			assert_not_nil(service, "service heredoc found")
			assert_eq(service, (read("files/openuf-bootstrap.init"):gsub("\n+$", "")),
				"service drifted: copy files/openuf-bootstrap.init into openuf-firstboot.sh")
			assert_true(fb:find(read("files/feed/openuf.pem"):gsub("\n+$", ""), 1, true) ~= nil,
				"apk key drifted")
		end
	},
	{
		-- The real reinstall() in sh, with the device's commands stubbed:
		-- what it asks apk to add on the first boot of a new image.
		name = "package: the bootstrap reinstalls the LuCI app with LuCI and the theme where it was registered",
		fn = function()
			local dir = os.tmpname()
			os.remove(dir)
			os.execute("mkdir -p " .. dir)
			local function added(luci, theme)
				local stubs = table.concat({
					"ip() { echo default; }", "nslookup() { :; }", "logger() { :; }", "sleep() { :; }",
					"uci() { [ \"$3\" = luci.themes.openUF ] && return " .. (theme and 0 or 1) .. "; return 1; }",
					"apk() { case \"$1\" in info) [ \"$3\" = luci-base ] && return " .. (luci and 0 or 1)
						.. "; return 1;; update) return 0;; add) shift; echo \"$*\" > " .. dir .. "/added;; esac; }",
				}, "\n")
				local f = io.open(dir .. "/run.sh", "w")
				-- Relative to the cwd sh inherits: $PWD is unset when lua is not started by a shell.
				f:write(stubs .. "\n. ./files/openuf-bootstrap.init\nreinstall >/dev/null\n")
				f:close()
				os.remove(dir .. "/added")
				os.execute("sh " .. dir .. "/run.sh")
				local r = io.open(dir .. "/added")
				local s = r and r:read("*l") or ""
				if r then r:close() end
				return s
			end
			local ok, err = pcall(function()
				assert_eq(added(false, false), "openuf", "no LuCI: the daemon alone")
				assert_eq(added(true, false), "openuf luci-app-openuf", "LuCI: its page too")
				assert_eq(added(true, true), "openuf luci-app-openuf luci-theme-openuf",
					"the theme where /etc/config/luci still registers it")
				assert_eq(added(false, true), "openuf", "no theme without LuCI")
			end)
			os.execute("rm -rf " .. dir)
			if not ok then error(err, 0) end
		end
	},
	{
		name = "package: the feed key, keep-list and Makefile agree on the key and repository files",
		fn = function()
			local mk, keep = read("Makefile"), read("files/openuf.keep")
			for _, path in ipairs({"/etc/apk/keys/openuf.pem", "/etc/apk/repositories.d/openuf.list"}) do
				assert_true(mk:find(path, 1, true) ~= nil, "Makefile installs " .. path)
				assert_true(keep:find(path, 1, true) ~= nil, "sysupgrade keeps " .. path)
			end
			for _, path in ipairs({"/etc/openuf/", "/etc/config/openuf",
					"/etc/init.d/openuf-bootstrap", "/etc/rc.d/S98openuf-bootstrap"}) do
				assert_true(keep:find(path, 1, true) ~= nil, "sysupgrade keeps " .. path)
			end
		end
	},
	{
		name = "package: every option the LuCI settings page writes is one the daemon reads",
		fn = function()
			local known = {}
			for _, o in ipairs(config.OPTIONS) do known[o[1]] = true end
			local js = read("../luci-app-openuf/htdocs/luci-static/resources/view/openuf/settings.js")
			local n = 0
			for name in js:gmatch("taboption%('[%w_]+', form%.[%w]+, '([%w_]+)'") do
				assert_true(known[name], "settings.js writes '" .. name .. "', which config.lua does not know")
				n = n + 1
			end
			for name in js:gmatch("flag%(s, '[%w_]+', '([%w_]+)'") do
				assert_true(known[name], "settings.js writes '" .. name .. "', which config.lua does not know")
				n = n + 1
			end
			assert_true(n >= 25, "the page's options were found (" .. n .. ")")
		end
	},
	{
		name = "package: USAGE's schema reference lists every option config.lua reads, with its default",
		fn = function()
			local usage = read("../USAGE.md")
			local ref = usage:match("### Configuration schema reference\n(.-)\n%-%-%-\n")
			assert_not_nil(ref, "the schema reference section")
			local kinds = {bool = "boolean", int = "integer", string = "string", list = "list of strings"}
			for _, o in ipairs(config.OPTIONS) do
				local d = o[3]
				if d == nil then d = "unset"
				elseif d == true then d = "`1`"
				elseif d == false then d = "`0`"
				else d = "`" .. tostring(d) .. "`" end
				local row = "| `" .. o[1] .. "` | " .. kinds[o[2]] .. " | " .. d .. " |"
				assert_true(ref:find(row, 1, true) ~= nil, "USAGE schema row: " .. row)
			end
			for _, list in ipairs({config.BOARD_OPTIONS, config.POLICY_OPTIONS, config.DEBUG_OPTIONS}) do
				for _, o in ipairs(list) do
					assert_true(ref:find("`" .. o[1] .. "`", 1, true) ~= nil, "USAGE documents " .. o[1])
				end
			end
		end
	},
	{
		name = "package: local.json is a conffile, and local.lua stays one while it is still read",
		fn = function()
			local cf = read("Makefile"):match("define Package/openuf/conffiles\n(.-)\nendef")
			assert_not_nil(cf, "conffiles found")
			assert_true(cf:find(config.JSON_FILE, 1, true) ~= nil, "local.json kept across upgrades")
			assert_true(cf:find(config.LOCAL_FILE, 1, true) ~= nil, "local.lua kept across upgrades")
			assert_true(cf:find("/etc/config/openuf", 1, true) ~= nil, "the UCI file too")
		end
	},
	{
		name = "package: the LuCI page's board and radio policy sections are ones the daemon reads",
		fn = function()
			local js = read("../luci-app-openuf/htdocs/luci-static/resources/view/openuf/settings.js")
			local known = {board = {}, radio_policy = {}}
			for _, o in ipairs(config.BOARD_OPTIONS) do known.board[o[1]] = true end
			for _, o in ipairs(config.POLICY_OPTIONS) do known.radio_policy[o[1]] = true end
			-- `const b = m.section(form.NamedSection, 'board', 'board', ...)`
			local vartype = {}
			for var, name, stype in js:gmatch("const (%w+) = m%.section%(form%.NamedSection, ([^,]+), '([%w_]+)'") do
				vartype[var] = stype
				if stype == "board" then
					assert_eq(name, "'" .. config.SECTION_NAMES.board .. "'", "the board section's name")
				end
			end
			assert_eq(vartype.b, "board", "the board section")
			assert_eq(vartype.p, "radio_policy", "the radio policy sections")
			-- The bands the page loops over are config.lua's.
			local bands = {}
			for band in (js:match("const bands = (%b[])") or ""):gmatch("%[ '([%w_]+)'") do
				bands[#bands + 1] = band
			end
			assert_eq(table.concat(bands, ","), table.concat(config.BANDS, ","), "the bands")
			local n = 0
			for var, name in js:gmatch("(%w+)%.option%(form%.%w+, '([%w_]+)'") do
				local stype = vartype[var]
				assert_not_nil(stype, "option " .. name .. " is on a known section")
				assert_true(known[stype][name], "settings.js writes " .. stype .. "." .. name
					.. ", which config.lua does not know")
				n = n + 1
			end
			assert_eq(n, 6, "led, hwassign and the four policy options")
		end
	},
	{
		name = "package: the shipped UCI config parses to the daemon's defaults",
		fn = function()
			local s = {}
			for k, v in read("files/openuf.config"):gmatch("option ([%w_]+) '([^']*)'") do s[k] = v end
			assert_nil(s.modelmap, "no model map option")
			local c = config.options(s)
			assert_eq(c.inform_url, "http://unifi:8080/inform", "default inform URL")
		end
	},
	{
		name = "package: removal takes sysconf's marked cron block out of root's crontab, and nothing else",
		fn = function()
			-- The markers live in sysconf.lua and in the prerm's sed; a drifted
			-- one leaves a nightly job calling the syswrapper.sh the removal
			-- took away, or deletes the operator's lines after it. So the
			-- prerm's own expression runs on the block apply_cron writes.
			local prerm = read("Makefile"):match("define Package/openuf/prerm\n(.-)\nendef")
			assert_not_nil(prerm, "prerm found")
			local expr = prerm:match("sed %-i '(/%^# openuf%-cron%-begin/[^']*)' /etc/crontabs/root")
			assert_not_nil(expr, "the prerm edits root's crontab")
			expr = expr:gsub("%$%$", "$")   -- make's escape
			local sysconf = dofile("src/openwrt/sysconf.lua")
			local files = {[sysconf.CRONTAB] = "# mine\n30 3 * * * /usr/bin/backup.sh\n"}
			sysconf._read_file = function(p) return files[p] end
			sysconf._write_file = function(p, c) files[p] = c; return true end
			sysconf._exec = function() return 0 end
			local real = io.stderr
			io.stderr = {write = function() end}
			local ok = sysconf.apply_cron({enabled = true, jobs = {
				{schedule = "0 4 * * *", cmd = "syswrapper.sh 11k-scan", enabled = true}}})
			io.stderr = real
			assert_true(ok, "block written")
			local tmp = "/tmp/openuf_test_prerm_crontab"
			local f = assert(io.open(tmp, "w"))
			f:write(files[sysconf.CRONTAB], "15 2 * * * /usr/bin/after.sh\n")
			f:close()
			local p = assert(io.popen("sed -e '" .. expr .. "' " .. tmp))
			local out = p:read("*a")
			p:close()
			os.remove(tmp)
			assert_eq(out, "# mine\n30 3 * * * /usr/bin/backup.sh\n15 2 * * * /usr/bin/after.sh\n",
				"the block is gone, the lines around it stay")
		end
	},
	{
		name = "package: every install path the LuCI backend reads is a file the package ships",
		fn = function()
			local src = read("../luci-app-openuf/root/usr/share/rpcd/ucode/luci.openuf")
			local n = 0
			for rel in src:gmatch("%${OPENUF}/([%w_/%.%-]+)") do
				if rel ~= "BUILD" then   -- written at build time
					local f = io.open("src/" .. rel, "r")
					assert_not_nil(f, "the backend reads " .. rel .. ", which src/ does not have")
					if f then f:close() end
					n = n + 1
				end
			end
			assert_true(n >= 2, "found the backend's paths (" .. n .. ")")
		end
	},
	{
		name = "package: the SSH adoption account gets a password and a listed shell, or is not created; its removal undoes both",
		fn = function()
			-- adopt_account() from the init script, run in sh against a scratch
			-- root: /etc paths moved, config_get_bool/logger/passwd stubbed.
			-- dropbear refuses a login whose shell is not in /etc/shells.
			local init = read("files/openuf.init")
			local fn = init:match("\n(adopt_account%(%) {\n.-\n})\n")
			local add = init:match("\n(shells_add%(%) {\n.-\n})\n")
			assert_not_nil(fn, "adopt_account found")
			assert_not_nil(add, "shells_add found")
			local root = os.tmpname()
			os.remove(root)
			os.execute("mkdir -p '" .. root .. "/bin' '" .. root .. "/etc/openuf' '" .. root .. "/share/hook'")
			fn = fn:gsub("/etc/", root .. "/etc/")
			add = add:gsub("/etc/", root .. "/etc/")
			local shell = root .. "/share/hook/adopt-shell.sh"
			-- passwd_ok: busybox passwd sets the hash on the "*"-locked entry, or fails.
			local function run(want, passwd_ok)
				local f = assert(io.open(root .. "/bin/passwd", "w"))
				f:write("#!/bin/sh\n" .. (passwd_ok
					and ("cat >/dev/null; sed -i \"s/^$1:\\*:/$1:\\$5\\$salt\\$hash:/\" '" .. root .. "/etc/shadow'\n")
					or "exit 1\n"))
				f:close()
				local h = assert(io.open(root .. "/share/hook/ssh-forwarding.sh", "w"))
				h:write("echo \"$1\" >> '" .. root .. "/hook.log'\n")
				h:close()
				local script = table.concat({
					"PATH='" .. root .. "/bin':$PATH",
					"OPENUF_DIR='" .. root .. "/share'",
					"STATE_DIR='" .. root .. "/etc/openuf'",
					"ADOPT_USER=ubnt",
					"ADOPT_GECOS='openuf bootstrap adoption'",
					"config_get_bool() { eval \"$1=" .. want .. "\"; }",
					"logger() { echo \"$*\" >> '" .. root .. "/log'; }",
					"chgrp() { :; }",
					add,
					fn,
					"adopt_account",
				}, "\n")
				local s = assert(io.open(root .. "/run.sh", "w"))
				s:write(script .. "\n")
				s:close()
				os.execute("chmod +x '" .. root .. "/bin/passwd'; touch '" .. root .. "/etc/passwd' '"
					.. root .. "/etc/shadow' '" .. root .. "/etc/group'; sh '" .. root .. "/run.sh'")
			end
			local function file(p)
				local f = io.open(root .. p, "r")
				if not f then return "" end
				local t = f:read("*a")
				f:close()
				return t
			end
			run(1, false)                               -- passwd fails
			local failed_passwd, failed_shadow, failed_log = file("/etc/passwd"), file("/etc/shadow"), file("/log")
			local failed_shells = file("/etc/shells")
			run(1, true)
			local made_shadow, made_shells = file("/etc/shadow"), file("/etc/shells")
			-- An account an older openUF made: in /etc/passwd, not in /etc/shells.
			local w = assert(io.open(root .. "/etc/shells", "w")); w:write("/bin/ash"); w:close()
			run(1, true)
			local repaired = file("/etc/shells")
			run(0, true)                                -- option turned off
			local after_off, shells_off, hook = file("/etc/passwd"), file("/etc/shells"), file("/hook.log")
			os.execute("rm -rf '" .. root .. "'")
			assert_true(failed_passwd:find("ubnt", 1, true) == nil, "no password: no account")
			assert_true(failed_shadow:find("ubnt", 1, true) == nil, "and no shadow line, blank or locked")
			assert_contains(failed_log, "not created", "and the log says so")
			assert_eq(failed_shells, "", "nor a shells line")
			assert_contains(made_shadow, "ubnt:$5$salt$hash:", "with passwd: the account, with its hash")
			assert_eq(made_shells, "/bin/sh\n/bin/ash\n" .. shell .. "\n",
				"a missing /etc/shells is made with musl's defaults and the hook")
			assert_eq(repaired, "/bin/ash\n" .. shell .. "\n", "an older account's shell is listed, on its own line")
			assert_true(after_off:find("ubnt", 1, true) == nil, "turned off: removed")
			assert_eq(shells_off, "/bin/ash\n", "with its shells line, and nothing else")
			assert_contains(hook, "restore", "and dropbear's forwarding restored")
			local prerm = read("Makefile"):match("define Package/openuf/prerm\n(.-)\nendef")
			assert_contains(prerm, "ssh-forwarding.sh restore", "package removal restores it too")
		end
	},
}
