# Demo

`docs/demo.gif` is a real run of `demo.sh`, rendered with `termgif.py` (needs Pillow).

```sh
cp app.py requirements.txt /tmp/blog && cd /tmp/blog
uv venv -p 3.11 .venv && uv pip install -p .venv/bin/python -r requirements.txt
curl -O https://osv-vulnerabilities.storage.googleapis.com/PyPI/all.zip && mv all.zip PyPI-all.zip
python path/to/termgif.py path/to/demo.sh demo.gif --cwd . --cols 104 --rows 26
```
