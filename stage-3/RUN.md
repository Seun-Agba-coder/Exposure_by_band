# Run

Build and start from this folder without manual setup:

```sh
docker build -t exposure-stage3 .
docker run --rm -e PORT=8080 -p 8080:8080 exposure-stage3
```

Then `curl http://127.0.0.1:8080/health` returns `{"status": "ok"}`.

Stop it with `docker stop <container>` or Ctrl+C locally.
