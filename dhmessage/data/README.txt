This folder is written while the site runs:
- offer-<id>.json: the private values of one offer, kept until its message arrives (or ten minutes)
- messages.json: the messages received
It must be writable by PHP. Keep it where a browser cannot fetch it.
