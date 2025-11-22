#!/usr/libexec/flua
local jail = require('jail')

function string:split (sep)
   local sep, fields = sep or ",", {}
   local pattern = string.format("([^%s]*)", sep)
   self:gsub(pattern, function(c) fields[#fields+1] = c end)
   return fields
end

local Valid_number = function (str, base, min, max)
   local n = tonumber(str, base)
   return n and (n >= min) and (n <= max)
end

local Valid_v4 = function (ip_and_prefix)
   local ip, prefix = ip_and_prefix:match("^%s*(.-)/%s*(.-)$")
   if not Valid_number(prefix, 10, -1, 32) then return false end
   local chunks = ip:split("%.")
   if #chunks ~= 4 then return false end
   for _,v in pairs(chunks) do
      if not Valid_number(v, 10, 0, 255) then return false end
   end
   return true
end

local Valid_v6 = function (ip_and_prefix)
   local ip, prefix = ip_and_prefix:match("^%s*(.-)/%s*(.-)$")
   if not Valid_number(prefix, 10, -1, 128) then return false end
   if (not ip:match("^([%x:]*:[%x:]*:[%x:]*)$"))
      or ip:match("::.+::") or ip:match(":::") or ip:match("%x%x%x%x%x") or ip:match(":$") then
      return false
   end
   local chunks = ip:split(":")
   if #chunks > 8 then return false end
   for _,v in pairs(chunks) do
      if v ~= "" and not Valid_number(v, 16, 0, 65535) then return false end
   end
   return true
end

local Parse = function (config_line)
   local t = config_line:split(",")
   if #t ~= 5 then return nil, "invalid format" end
   local name, allow, interface, family, ip_and_pfx = t[1], t[2], t[3], t[4], t[5]
   -- jail name, must not be empty, must not contain .
   if name:len() == 0 or name:find("%.") then
      return nil, "invalid jail name (field 1)" end
   if allow ~= "1" and allow ~= "0" then
      return nil, "invalid allow (field 2)" end
   if family == "AF_INET" then if not Valid_v4(ip_and_pfx) then
	 return nil, "invalid IP_addr or prefix (field 5)" end
   elseif family == "AF_INET6" then if not Valid_v6(ip_and_pfx) then
	 return nil, "invalid IP_addr or prefix (field 5)" end
   else return nil, "invalid address_family (field 4)" end
   return {name, table.concat({allow, interface, family, ip_and_pfx}, ",")}
end

local Config = function (path)
   local f, err = io.open(path, "r")
   if not f then return nil, "Error opening file: " .. err end
   local t, line_num = {}, 1
   for line in f:lines() do
      -- remove comments (everything after first # in line)
      -- then remove all whitespace characters
      local pos = string.find(line, "#")
      if pos then line = string.sub(line, 1, pos - 1) end
      line = line.gsub(line, "%s+", "")
      if string.len(line) > 0 then
	 local p, err = Parse(line)
	 if not p then
	    return nil, "parse error in config " .. path .. ":" .. line_num .. "\n\t" .. err
	 end
	 table.insert(t, p)
      end
      line_num = line_num + 1
   end
   f:close()
   return t
end

local Rules = function (config)
   local t, j = {}, {}
   for jparams in jail.list() do j[jparams["name"]] = jparams["jid"] end
   for _, v in pairs(config) do
      if v[1] == "*" then
	 for _, jid in pairs(j) do table.insert(t, tostring(jid) .. "," .. v[2]) end
      elseif j[v[1]] then table.insert(t, tostring(j[v[1]]) .. "," .. v[2]) end
   end
   return table.concat(t, "@")
end

if #arg == 2 and arg[1] == "-n" then
   local c, err = Config(arg[2])
   if not c then io.stderr:write(err .. "\n", 1); os.exit(1) end
   print(Rules(c))
elseif #arg == 1 then
   local c, err = Config(arg[1])
   if not c then io.stderr:write(err .. "\n", 1); os.exit(1) end
   if not os.execute("sysctl security.mac.ipacl.rules=" .. Rules(c) .. " 1>/dev/null")
   then os.exit(2) end
else io.stderr:write("usage: " .. arg[0] .. " [-n] CONFIG_FILE\n\n"); os.exit(3) end
