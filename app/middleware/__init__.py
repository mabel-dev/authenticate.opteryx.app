# middleware package
#
# There is deliberately no rate limiting here. `RateLimitMiddleware` lived in
# `app/middleware/rate_limit.py` until 4bc8135 ("remove deps", 2026-01-03),
# which removed it along with the `redis` dependency it needed. It counted
# requests in a Valkey instance named by the `connection-throttling-valkey`
# secret, and failed open whenever that instance was unreachable.
#
# There is no Valkey instance at present, so restoring the middleware as-is
# would fail open on every request and throttle nothing. `/token` is therefore
# unthrottled. Its orphaned tests were removed rather than left failing; see
# `git show 4bc8135^:app/middleware/rate_limit.py` for the implementation and
# `git show 4bc8135^:tests/test_rate_limiting.py` for the limits it enforced
# (10/min on /token, 30/min on /v1/admin/*, 100/min elsewhere).
from opteryx_shared_services.audit import AuditMiddleware
