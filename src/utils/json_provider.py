from flask.json.provider import DefaultJSONProvider
from datetime import date, datetime
from uuid import UUID

class JSONProvider(DefaultJSONProvider):
    @staticmethod
    def default(value):
        if isinstance(value, (datetime, date)):
            return value.isoformat()

        if isinstance(value, UUID):
            return str(value)

        return DefaultJSONProvider.default(value)
