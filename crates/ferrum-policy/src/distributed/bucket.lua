-- FR-19 distributed token bucket, protocol 1 (RL-00 spike candidate; RL-02 owns the real file).
-- KEYS[1]  bucket key (derived from compiled identity, never from request data)
-- ARGV[1]  protocol version, must be "1"
-- ARGV[2]  rate, whole tokens per second, 1..1000000
-- ARGV[3]  burst, whole tokens, 1..1000000
-- ARGV[4]  generation, 1..4294967295
-- Reply    {code, allowed, micro_tokens, retry_after_us, now_us, generation}
--   code 0 ok, 1 stale (request generation lower: stored parameters applied),
--        2 conflict (same generation, other parameters: no write),
--        3 malformed state (no write), 4 bad arguments (no write)
-- State    string "1:<generation>:<rate>:<burst>:<micro_tokens>:<updated_us>", written with PX.
local SCALE = 1000000

local function int(s, max)
  if type(s) ~= 'string' or #s > 16 or not string.match(s, '^[1-9]%d*$') then
    return nil
  end
  local n = tonumber(s)
  if n > max then
    return nil
  end
  return n
end

local function nonneg(s, max)
  if s == '0' then
    return 0
  end
  return int(s, max)
end

-- Exact ceil(a / b) for 0 <= a, 1 <= b and a + b < 2^53.
local function ceil_div(a, b)
  local q = math.floor(a / b)
  while q * b > a do
    q = q - 1
  end
  while (q + 1) * b <= a do
    q = q + 1
  end
  if q * b < a then
    q = q + 1
  end
  return q
end

if #KEYS ~= 1 or #ARGV ~= 4 or ARGV[1] ~= '1' then
  return {4, 0, 0, 0, 0, 0}
end
local rate = int(ARGV[2], 1000000)
local burst = int(ARGV[3], 1000000)
local gen = int(ARGV[4], 4294967295)
if not rate or not burst or not gen then
  return {4, 0, 0, 0, 0, 0}
end

local clock = redis.call('TIME')
local now = tonumber(clock[1]) * SCALE + tonumber(clock[2])
local key = KEYS[1]
local raw = redis.pcall('GET', key)

local code = 0
local sg, sr, sb, tok, ts
if raw == false then
  sg, sr, sb, tok, ts = gen, rate, burst, burst * SCALE, now
elseif type(raw) == 'table' and raw.err then
  -- Only a wrong-typed key is malformed state; anything else (ACL, OOM) stays an error.
  if string.find(raw.err, 'WRONGTYPE', 1, true) then
    return {3, 0, 0, 0, now, 0}
  end
  return redis.error_reply(raw.err)
elseif type(raw) ~= 'string' then
  return {3, 0, 0, 0, now, 0}
else
  local a, b, c, d, e = string.match(raw, '^1:(%d+):(%d+):(%d+):(%d+):(%d+)$')
  sg, sr, sb = int(a, 4294967295), int(b, 1000000), int(c, 1000000)
  tok, ts = nonneg(d, 1000000000000), nonneg(e, 9007199254740991)
  if not sg or not sr or not sb or not tok or not ts or tok > sb * SCALE then
    return {3, 0, 0, 0, now, 0}
  end
end

if gen == sg and (rate ~= sr or burst ~= sb) then
  return {2, 0, 0, 0, now, sg}
end

-- Refill under the stored parameters; time never runs backwards.
local cap = sb * SCALE
if now > ts then
  if tok < cap then
    local fill = ceil_div(cap - tok, sr)
    local elapsed = now - ts
    if elapsed >= fill then
      tok = cap
    else
      tok = tok + elapsed * sr
    end
  end
  ts = now
end

local adopted = false
if gen > sg then
  -- Higher generation takes over; carried tokens are clamped, never topped up.
  sg, sr, sb = gen, rate, burst
  cap = sb * SCALE
  if tok > cap then
    tok = cap
  end
  adopted = true
elseif gen < sg then
  code = 1
end

local allowed = 0
local retry = 0
if tok >= SCALE then
  tok = tok - SCALE
  allowed = 1
else
  retry = ceil_div(SCALE - tok, sr)
end

if allowed == 1 or adopted or raw == false then
  local ttl = ceil_div(ceil_div(cap - tok, sr), 1000) + 1000
  redis.call('SET', key, string.format('1:%d:%d:%d:%d:%d', sg, sr, sb, tok, ts), 'PX', ttl)
end
return {code, allowed, tok, retry, now, sg}
