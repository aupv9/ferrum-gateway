-- FR-19 bucket script, protocol 1 (docs/distributed-rate-limiting-design.md section 4.3).
-- Owner: RL-02. RL-01 placeholder: refuses every call without reading or writing any key, so a
-- premature caller fails (per failureMode) instead of being admitted.
return redis.error_reply('ferrum: bucket script not implemented')
