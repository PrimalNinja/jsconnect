This folder is written while the site runs:
- offer-<id>.json: the private values of one offer, its mode and group, kept until its message or secret arrives (or ten minutes)
- wire-<id>.json: a copy of what crossed the wire for one delivered session (public values and masks only), for the eavesdropper to fetch; swept after ten minutes
- messages.json: the messages and secrets received (the text when it is UTF-8, and the bytes as hex)
It must be writable by PHP. Keep it where a browser cannot fetch it.
