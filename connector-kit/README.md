# servonaut-connector

Write a Servonaut connector as a few plain Python functions. The package is the
MCP server around them: paging, error codes, waiting after a rate limit and
keeping secrets out of answers and logs.

```python
from servonaut_connector import Connector, Server, bearer

connector = Connector(__name__)
api = connector.api("https://api.example.com/v1", auth=bearer("token"))


@connector.list_servers
def list_servers():
    for item in api.items("/servers", "servers"):
        yield Server(id=str(item["id"]), name=item["name"])
```

The package needs a `connector.toml` next to this file and a `__main__.py` that
calls `connector.run()`.

Files a connector keeps go through `connector.save("token", value)`. They are
in `connector.home`, the folder `.servonaut-connector/<family>` below your home
folder, readable only by your user (on Windows, by the rights of the home folder).

Make `from servonaut_connector import ...` the first import of your package:
what is printed before it goes to standard output, which belongs to the protocol.
