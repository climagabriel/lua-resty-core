-- Copyright (C) Gabriel Clima


local base = require "resty.core.base"
base.allows_subsystem('http')


local ffi = require "ffi"
local C = ffi.C
local ffi_str = ffi.string
local get_request = base.get_request
local error = error
local errmsg = base.get_errmsg_ptr()
local get_size_ptr = base.get_size_ptr
local FFI_OK = base.FFI_OK
local FFI_DECLINED = base.FFI_DECLINED


ffi.cdef[[
int ngx_http_lua_ffi_ssl_get_ja3(ngx_http_request_t *r,
    const char **out, size_t *outlen, char **err);

int ngx_http_lua_ffi_ssl_get_ja3_hash(ngx_http_request_t *r,
    const char **out, size_t *outlen, char **err);
]]


local _M = { version = base.version }


local ccharpp = ffi.new("const char*[1]")


-- Returns ja3, err.
-- ja3 is the JA3 fingerprint string, e.g.
--     "771,4865-4866-4867-...,0-23-65281-...,29-23-30,0".
-- The value is computed and cached on first call, which must happen during
-- the ssl_client_hello phase (the underlying OpenSSL ClientHello accessors
-- are only valid then).  Later phases (rewrite, access, content, log, ...)
-- reuse the cached value.
function _M.get_ja3()
    local r = get_request()
    if not r then
        error("no request found")
    end

    local sizep = get_size_ptr()

    local rc = C.ngx_http_lua_ffi_ssl_get_ja3(r, ccharpp, sizep, errmsg)
    if rc == FFI_OK then
        return ffi_str(ccharpp[0], sizep[0])
    end

    if rc == FFI_DECLINED then
        return nil, ffi_str(errmsg[0])
    end

    return nil, ffi_str(errmsg[0])
end


-- Returns ja3_hash, err.
-- ja3_hash is the lowercase hex md5 of the JA3 fingerprint string.
-- Same lifecycle as get_ja3().
function _M.get_ja3_hash()
    local r = get_request()
    if not r then
        error("no request found")
    end

    local sizep = get_size_ptr()

    local rc = C.ngx_http_lua_ffi_ssl_get_ja3_hash(r, ccharpp, sizep, errmsg)
    if rc == FFI_OK then
        return ffi_str(ccharpp[0], sizep[0])
    end

    if rc == FFI_DECLINED then
        return nil, ffi_str(errmsg[0])
    end

    return nil, ffi_str(errmsg[0])
end


return _M
