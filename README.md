# Nemo

Nemo serves HTTPS discovery for local Kelp QA. It accepts POST requests at
`/growtopia/server_data.php` and advertises the loopback UDP endpoint supplied
at launch. Nemo and Kelp run as separate processes. Nemo uses the Python 3
standard library and requires a TLS certificate and private key. Login and
account handling are outside the discovery route.

```sh
python3 -B nemo.py --cert /path/to/discovery.crt --key /path/to/discovery.key \
  --udp-port 64645 --https-port 8443 --login-host localhost
```

Use a certificate that matches the discovery hostname. To verify locally, send a
POST with curl and pass the public certificate using `--cacert`. The response
should advertise the UDP port of your running Kelp QA instance.
