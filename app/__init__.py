"""BLUESHIFT — SOC process simulator."""
import os

from dotenv import load_dotenv

# Load local configuration from the repo-root .env (if present) before any
# submodule reads environment variables.
load_dotenv(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), ".env"))
