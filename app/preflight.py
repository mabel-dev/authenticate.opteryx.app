"""What this service must be able to reach before it is allowed to serve.

    python -m app.preflight && exec <server> ...

Run from the Dockerfile's CMD, ahead of the server, so an instance that cannot
reach its dependencies exits the container non-zero without ever opening a
port. On Cloud Run that fails the revision, so a broken build cannot swap out a
working one. See `opteryx_shared_services.preflight` for why that guarantee
cannot live in the ASGI lifespan alone.

This file is only the declaration -- the engine, the probe shapes and the
alerting are shared across the fleet.
"""

import sys

from opteryx_shared_services.preflight import Preflight
from opteryx_shared_services.preflight import firestore_read
from opteryx_shared_services.preflight import secret_manager

preflight = Preflight(
    component="authenticate",
    checks=(
        # This service is the fleet's heaviest Secret Manager user: signing keys
        # and the mail credential are all resolved through it, so a denial here
        # means no token can be minted at all.
        secret_manager(),
        # `clients` is read on every credential exchange. The configuration
        # document shares the `(default)` database, so this covers both.
        firestore_read("firestore-clients", collection="clients", database_key="CLIENTS_FIRESTORE_DATABASE"),
    ),
)

__all__ = ["preflight"]


if __name__ == "__main__":
    sys.exit(preflight.main())
