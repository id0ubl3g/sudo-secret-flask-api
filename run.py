from config.path_config import add_project_root_to_path
from dotenv import load_dotenv
import logging
import os

load_dotenv()
add_project_root_to_path()

logging.basicConfig(
    level=os.getenv("LOG_LEVEL", "INFO").upper(),
    format="%(asctime)s %(levelname)s %(name)s %(message)s"
)

from src.api.app import Server

server = Server()
app = server.app

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)
