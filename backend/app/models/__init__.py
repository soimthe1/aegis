"""All tables. Import from here so Alembic and the app see the complete metadata."""
from app.models.base import Base, utcnow  # noqa: F401
from app.models.kb import *  # noqa: F401,F403
from app.models.bundles import *  # noqa: F401,F403
from app.models.inventory import *  # noqa: F401,F403
from app.models.exposure import *  # noqa: F401,F403
from app.models.response import *  # noqa: F401,F403
from app.models.platform import *  # noqa: F401,F403
