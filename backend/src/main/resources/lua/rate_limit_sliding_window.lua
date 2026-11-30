-- Atomic sliding-window log rate limiter for AI Security Gateway.
-- KEYS[1]: rate_limit:{tenantId}:{employeeId}
-- ARGV[1]: current timestamp in milliseconds
-- ARGV[2]: rolling window size in milliseconds
-- ARGV[3]: maximum allowed requests per window
-- ARGV[4]: unique member identifier for this request
local key = KEYS[1]
local now = tonumber(ARGV[1])
local window = tonumber(ARGV[2])
local limit = tonumber(ARGV[3])
local member = ARGV[4]

local clear_before = now - window
redis.call('ZREMRANGEBYSCORE', key, 0, clear_before)

local count = tonumber(redis.call('ZCARD', key))
local allowed = 0

if count < limit then
    redis.call('ZADD', key, now, member)
    count = count + 1
    allowed = 1
    redis.call('PEXPIRE', key, window)
end

local remaining = limit - count
if remaining < 0 then
    remaining = 0
end

local oldest = redis.call('ZRANGE', key, 0, 0, 'WITHSCORES')
local reset_ms = now + window
if oldest ~= nil and #oldest >= 2 then
    reset_ms = tonumber(oldest[2]) + window
end

return allowed .. ':' .. remaining .. ':' .. reset_ms
