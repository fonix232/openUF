-- Tests for src/openwrt/das.lua (the RADIUS Dynamic Authorization dispatcher).
-- Run from project root: lua tests/run_tests.lua

OPENUF_TEST_MODE = true
local cjson = require("cjson")
local das   = require("openwrt.das")

-- A RADIUS packet: code, id 7, a zero authenticator, and {type, value} attrs.
local function packet(code, attrs)
	local body = {}
	for _, a in ipairs(attrs or {}) do
		body[#body + 1] = string.char(a[1], #a[2] + 2) .. a[2]
	end
	local b = table.concat(body)
	local len = 20 + #b
	return string.char(code, 7, math.floor(len / 256), len % 256)
		.. string.rep("\0", 16) .. b
end

-- The digests from the openssl(1) CLI, so the packets below are built
-- independently of das.lua and of the lua-openssl binding it uses.
local function hex(s)
	return (s:gsub(".", function(c) return ("%02x"):format(c:byte()) end))
end
local function openssl(args, data)
	local path = os.tmpname()
	local f = assert(io.open(path, "wb"))
	f:write(data)
	f:close()
	local p = assert(io.popen("openssl dgst -md5 -binary " .. args .. " " .. path))
	local out = p:read("*a")
	p:close()
	os.remove(path)
	assert(#out == 16, "openssl dgst gave " .. #out .. " bytes")
	return out
end
local function md5(data) return openssl("", data) end
local function hmac_md5(key, data) return openssl("-mac HMAC -macopt hexkey:" .. hex(key), data) end

local function attr(t, v) return string.char(t, #v + 2) .. v end
local ZERO16 = string.rep("\0", 16)

-- An RFC 5176 request signed with secret: the Message-Authenticator first
-- (over the packet with both zeroed), then the Request Authenticator.
local function request(code, attrs, secret, with_ma)
	local body = table.concat(attrs or {})
	local at = #body
	if with_ma then body = body .. attr(80, ZERO16) end
	local len = 20 + #body
	local head = string.char(code, 7, math.floor(len / 256), len % 256)
	if with_ma then body = body:sub(1, at + 2) .. hmac_md5(secret, head .. ZERO16 .. body) end
	return head .. md5(head .. ZERO16 .. body .. secret) .. body
end

-- hostapd's answer (radius_msg_finish_das_resp): always with an MA.
local function answer(code, req_auth, secret)
	local body = attr(80, ZERO16)
	local len = 20 + #body
	local head = string.char(code, 7, math.floor(len / 256), len % 256)
	body = attr(80, hmac_md5(secret, head .. req_auth .. body))
	return head .. md5(head .. req_auth .. body .. secret) .. body
end

-- Whether pkt is an answer to req_auth signed with secret.
local function response_ok(pkt, req_auth, secret)
	local mac = hmac_md5(secret, pkt:sub(1, 4) .. req_auth .. pkt:sub(21, #pkt - 16) .. ZERO16)
	return pkt:sub(#pkt - 15) == mac
		and pkt:sub(5, 20) == md5(pkt:sub(1, 4) .. req_auth .. pkt:sub(21) .. secret)
end

-- Whether pkt is a request signed with secret (Request Authenticator only).
local function request_ok(pkt, secret)
	return pkt:sub(5, 20) == md5(pkt:sub(1, 4) .. ZERO16 .. pkt:sub(21) .. secret)
end

-- hostapd's secret is "h<port>"; each client has its own.
local PLAN = {
	{port = 3801, secret = "h3801", nas_id = "ap-corp", ssid = "corp",
		clients = {{cidr = "192.0.2.10/32", secret = "s10"}}},
	{port = 3802, secret = "h3802", nas_id = "ap-lab",  ssid = "lab",
		clients = {{cidr = "192.0.2.10/32", secret = "s10"}, {cidr = "198.51.100.0/24", secret = "s100"}}},
	{port = 3803, secret = "h3803", ssid = "staff", clients = {{cidr = "192.0.2.99/32", secret = "s99"}}},
}

-- relay() stub: answers[port] = code, or nil for no answer; records calls.
-- hostapd only answers a request signed with its own secret.
local function stub_relay(answers)
	local calls = {}
	return function(port, data)
		calls[#calls + 1] = port
		local code = answers[port]
		if not (code and request_ok(data, "h" .. port)) then return nil end
		return answer(code, data:sub(5, 20), "h" .. port)
	end, calls
end

return {
	{
		name = "das: a RADIUS packet parses to its code and attributes; junk does not",
		fn = function()
			local code, attrs = das.parse(packet(40, {{32, "ap-corp"}, {30, "00-00-5E-00-53-01:corp"}}))
			assert_eq(code, 40, "Disconnect-Request")
			assert_eq(attrs[32], "ap-corp", "NAS-Identifier")
			assert_eq(attrs[30], "00-00-5E-00-53-01:corp", "Called-Station-Id")
			assert_nil(das.parse("short"), "under 20 bytes")
			local p = packet(43, {{32, "x"}})
			assert_nil(das.parse(p:sub(1, -2)), "length field longer than the datagram")
			assert_nil(das.parse(p:sub(1, 20) .. string.char(32, 1)), "attribute length below 2")
			local bad = string.char(43, 7, 0, 23) .. string.rep("\0", 16) .. string.char(32, 9, 65)
			assert_nil(das.parse(bad), "attribute running past the packet")
		end
	},
	{
		name = "das: CIDR matching",
		fn = function()
			assert_true(das.in_cidr("192.0.2.10", "192.0.2.10/32"), "exact /32")
			assert_false(das.in_cidr("192.0.2.11", "192.0.2.10/32"), "neighbour of a /32")
			assert_true(das.in_cidr("198.51.100.77", "198.51.100.0/24"), "inside a /24")
			assert_false(das.in_cidr("198.51.101.1", "198.51.100.0/24"), "outside a /24")
			assert_true(das.in_cidr("192.0.2.10", "192.0.2.10"), "bare address is /32")
			assert_true(das.in_cidr("2001:db8::1", "2001:db8::1/128"), "IPv6 exact")
			assert_false(das.in_cidr("2001:db8::2", "2001:db8::1/128"), "IPv6 other")
			assert_false(das.in_cidr("999.0.0.1", "0.0.0.0/0"), "not an address")
		end
	},
	{
		name = "das: routing by NAS-Identifier, then Called-Station-Id SSID, else every allowed WLAN",
		fn = function()
			local function ports(list)
				local p = {}
				for _, e in ipairs(list) do p[#p + 1] = e.port end
				return table.concat(p, ",")
			end
			assert_eq(ports(das.route(PLAN, "192.0.2.10", {[32] = "ap-lab"})), "3802", "NAS-Identifier")
			assert_eq(ports(das.route(PLAN, "192.0.2.10", {[30] = "00-00-5E-00-53-01:corp"})), "3801",
				"Called-Station-Id SSID")
			assert_eq(ports(das.route(PLAN, "192.0.2.10", {})), "3801,3802", "fan out to the allowed WLANs")
			assert_eq(ports(das.route(PLAN, "198.51.100.5", {})), "3802", "only where the source is a client")
			assert_eq(ports(das.route(PLAN, "198.51.100.5", {[32] = "ap-corp"})), "3802",
				"a NAS-Identifier the source may not address does not widen it")
			assert_eq(#das.route(PLAN, "203.0.113.1", {[32] = "ap-corp"}), 0, "an unlisted source gets nothing")
		end
	},
	{
		name = "das: handle relays requests, answers with the first ACK, else a NAK; ignores the rest",
		fn = function()
			local disc = request(40, nil, "s10")
			local relay, calls = stub_relay({[3801] = 42, [3802] = 41})
			local ans = das.handle(PLAN, disc, "192.0.2.10", relay)
			assert_eq(ans:byte(1), 41, "Disconnect-ACK from the WLAN that had the session")
			assert_eq(table.concat(calls, ","), "3801,3802", "tried in order")
			relay, calls = stub_relay({[3801] = 41, [3802] = 41})
			das.handle(PLAN, request(43, nil, "s10"), "192.0.2.10", relay)
			assert_eq(table.concat(calls, ","), "3801", "stops at the first ACK")
			relay = stub_relay({[3801] = 45, [3802] = 45})
			assert_eq(das.handle(PLAN, request(43, nil, "s10"), "192.0.2.10", relay):byte(1), 45,
				"CoA-NAK when none accepts")
			relay, calls = stub_relay({[3801] = 41})
			assert_nil(das.handle(PLAN, disc, "203.0.113.1", relay), "unlisted source: no answer")
			assert_eq(#calls, 0, "and nothing relayed")
			assert_nil(das.handle(PLAN, request(40, nil, "wrong"), "192.0.2.10", relay),
				"a listed source with the wrong secret: no answer")
			assert_eq(#calls, 0, "and nothing relayed")
			assert_nil(das.handle(PLAN, packet(1), "192.0.2.10", relay), "Access-Request is not ours")
			assert_nil(das.handle(PLAN, "junk", "192.0.2.10", relay), "junk")
			relay = stub_relay({})
			assert_nil(das.handle(PLAN, disc, "192.0.2.10", relay), "hostapd silent: nothing to send")
		end
	},
	{
		name = "das: a request is re-signed with hostapd's secret, the answer with the sender's",
		fn = function()
			-- Two senders with different secrets on one WLAN, with and without
			-- a Message-Authenticator: hostapd sees its own secret, each sender
			-- gets an answer it can verify with its own.
			for _, with_ma in ipairs({false, true}) do
				for _, s in ipairs({{"192.0.2.10", "s10"}, {"198.51.100.5", "s100"}}) do
					local req = request(40, {attr(32, "ap-lab"), attr(1, "alice")}, s[2], with_ma)
					local seen
					local ans = das.handle(PLAN, req, s[1], function(port, data)
						seen = data
						return answer(41, data:sub(5, 20), "h" .. port)
					end)
					local what = s[1] .. (with_ma and " with MA" or "")
					assert_true(request_ok(seen, "h3802"), what .. ": relayed signed with hostapd's secret")
					if with_ma then
						assert_eq(seen:sub(-16), hmac_md5("h3802", seen:sub(1, 4) .. ZERO16
							.. seen:sub(21, -17) .. ZERO16), what .. ": its MA re-signed byte for byte")
					end
					assert_eq(seen:sub(21, 28), req:sub(21, 28), what .. ": the attributes unchanged")
					assert_true(response_ok(ans, req:sub(5, 20), s[2]), what .. ": answer signed for the sender")
				end
			end
			-- A forged MA under a correct Request Authenticator is dropped.
			local req = request(40, {attr(32, "ap-lab")}, "s10", true)
			local head = req:sub(1, 4)
			local body = req:sub(21, -17) .. string.rep("x", 16)
			local forged = head .. md5(head .. ZERO16 .. body .. "s10") .. body
			local relay, calls = stub_relay({[3802] = 41})
			assert_nil(das.handle(PLAN, forged, "192.0.2.10", relay), "a bad MA: no answer")
			assert_eq(#calls, 0, "and nothing relayed")
		end
	},
	{
		name = "das: crypto.md5 / hmac_md5 match openssl(1)",
		fn = function()
			local crypto = require("unifi.crypto")
			assert_eq(crypto.md5("abc"), md5("abc"), "MD5")
			assert_eq(crypto.hmac_md5("key", "abc"), hmac_md5("key", "abc"), "HMAC-MD5")
		end
	},
	{
		name = "wlan: a RADIUS server that arrives with certificate filenames (RadSec) is dropped",
		fn = function()
			local wlan = require("unifi.wlan")
			local real = io.stderr
			local log = {}
			io.stderr = {write = function(_, m) log[#log + 1] = m end}
			local a = {
				["radius.auth.1.ip"] = "192.0.2.10", ["radius.auth.1.secret"] = "s",
				["radius.auth.2.ip"] = "192.0.2.11", ["radius.auth.2.secret"] = "s",
				["radius.auth.2.ca_cert"] = "ca.pem",
				["radius.auth.3.ip"] = "192.0.2.12", ["radius.auth.3.secret"] = "s",
				["radius.auth.3.tls"] = "enabled",
				["radius.auth.4.ip"] = "192.0.2.13", ["radius.auth.4.secret"] = "s",
				["radius.auth.4.tls"] = "disabled",
			}
			local r = wlan.parse_radius(a)
			assert_eq(#r.auth, 2, "the plaintext servers stay, tls=disabled among them")
			a["radius.auth.4.ip"] = nil
			assert_eq(r.auth[1].ip, "192.0.2.10", "and it is the plain one")
			a["radius.auth.1.private_key"] = "k.pem"
			assert_nil(wlan.parse_radius(a), "every server RadSec: no usable server")
			io.stderr = real
			assert_true(table.concat(log):find("RadSec", 1, true) ~= nil, "logged")
			assert_true(table.concat(log):find("secret", 1, true) == nil, "never the secret")
		end
	},
	{
		name = "das: wlan.parse_radius takes DAS only when radius.das.status is enabled",
		fn = function()
			local wlan = require("unifi.wlan")
			local a = {
				["radius.auth.1.ip"] = "192.0.2.10", ["radius.auth.1.secret"] = "s",
				["radius.das.port"] = "3801", ["radius.das.secret"] = "s",
				["radius.das.client"] = "192.0.2.10",
				["radius.dad.client.1.cidr"] = "192.0.2.10/32",
			}
			a["radius.das.status"] = "enabled"
			assert_eq(wlan.parse_radius(a).das.port, 3801, "enabled: parsed")
			assert_eq(wlan.parse_radius(a).das.clients[1].secret, "s", "a client without its own secret: das.secret")
			a["radius.dad.client.1.secret"] = "c1"
			a["radius.dad.client.2.cidr"] = "198.51.100.9/32"
			a["radius.dad.client.2.secret"] = "c2"
			local d = wlan.parse_radius(a).das
			assert_eq(d.clients[1].secret .. "," .. d.clients[2].secret, "c1,c2", "each client's own secret")
			assert_eq(d.secret, "s", "hostapd keeps das.secret")
			a["radius.das.status"] = "disabled"
			assert_nil(wlan.parse_radius(a).das, "disabled: no DAS")
			a["radius.das.status"] = nil
			assert_nil(wlan.parse_radius(a).das, "absent: no DAS")
			a["radius.das.status"] = "enabled"
			a["radius.das.port"] = "80"
			assert_nil(wlan.parse_radius(a).das, "a privileged port is refused")
		end
	},
	{
		name = "das: the plan holds Enterprise WLANs with DAS only, and is written only when it changes",
		fn = function()
			local das_cfg = {port = 3801, secret = "s", listen = 3799,
				clients = {{cidr = "192.0.2.10/32", secret = "c"}}}
			local plan = das.plan({
				{ssid = "corp", security = "wpa2-eap", radius = {nas_id = "n", das = das_cfg}},
				{ssid = "psk",  security = "wpa2",     radius = {das = das_cfg}},
				{ssid = "eap-no-das", security = "wpa3-eap", radius = {}},
			})
			assert_eq(#plan, 1, "only the Enterprise WLAN with DAS")
			assert_eq(plan[1].ssid, "corp", "corp")
			local file = os.tmpname()
			os.remove(file)
			assert_true(das.save(plan, file, cjson), "written")
			assert_false(das.save(plan, file, cjson), "unchanged: not rewritten")
			local f = io.open(file, "r")
			local back = das.load(f:read("*a"), cjson)
			f:close()
			assert_eq(back[1].port, 3801, "round-trips")
			assert_eq(back[1].secret, "s", "with hostapd's secret")
			assert_eq(back[1].clients[1].secret, "c", "and each client's")
			assert_eq(das.listen_port(back), 3799, "and the dispatcher's port")
			local p = io.popen("stat -c %a '" .. file .. "'")
			assert_eq(p:read("*l"), "600", "secrets: root only")
			p:close()
			assert_eq(#das.load('[{"port": 3801, "clients": ["192.0.2.10/32"]}]', cjson), 0,
				"a plan from before the per-client secrets is not used")
			assert_true(das.save({}, file, cjson), "an empty plan removes it")
			assert_nil(io.open(file, "r"), "file gone")
			assert_eq(#das.load("{garbage", cjson), 0, "garbage loads empty")
		end
	},
}
