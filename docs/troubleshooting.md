# Troubleshooting

| What you see | Why | What to do |
|---|---|---|
| `Set NEO4J_PASSWORD in .env` | There is no `.env` | `cp .env.example .env` and set the password |
| Neo4j keeps restarting, or "authentication failure" | The password changed after the first start. Neo4j keeps the first one | Put the old password back. Or delete the graph with `docker compose down -v`: it is rebuilt from the packaged file |
| "The knowledge graph is still loading" | The first start fills the database | Wait a minute or two. `curl localhost:8090/api/health` says `ok` when ready |
| The report says that no AI model was used | No key is set, or today's free quota is spent | Set a key in `.env` and run `make up`. Quotas return the next day |
| "Live search was off" | The search container is not running, or search engines refuse it | `docker compose restart searxng`. Cases work without it |
| "This case is no longer open" | The app keeps the last eight cases in memory, not on disk | Send the log again. Use "Copy as text" or "Print" to keep a report |
| Port 8090 is taken | Another program uses it | `PORT=8095 make up` |
| No map, only text | The browser has no 3D graphics | Turn on hardware acceleration in its settings |
| The computer becomes slow | Neo4j needs about 1 GB of memory | Stop other containers. `docker compose stop searxng` saves some more |
| `docker compose build` stops while downloading | Slow connection | Run it again: finished downloads are kept |
