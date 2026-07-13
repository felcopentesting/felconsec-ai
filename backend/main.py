"""FelconSec AI — Backend Application Entry Point."""
import os
import sys

# Ensure backend/src is on the path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "src"))

import uvicorn

from felconsec.api.rest.main import app
from felconsec.core import config

if __name__ == "__main__":
    uvicorn.run(
        "felconsec.api.rest.main:app",
        host=config.api.host,
        port=config.api.port,
        reload=config.api.debug,
        workers=1 if config.api.debug else config.api.workers,
        log_level=config.log_level.lower(),
    )
