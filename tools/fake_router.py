#!/usr/bin/env python3
"""A made-up home router, to test how `beacon node` maps its ports, in a container network
that has no way out. It answers SSDP searches, serves the description of an
InternetGatewayDevice and its SOAP actions, and speaks NAT-PMP. It writes each request
that it gets to stdout. See docs/TESTS.md.

    fake_router.py ADDRESS [--no-upnp] [--no-pmp] [--only-permanent] [--lifetime SECONDS]
                   [--location-host HOST] [--outside IP]

ADDRESS is the router's own address in the network. --only-permanent refuses leases other
than 0 with code 725, as some routers do. --lifetime is the most that NAT-PMP grants.
--location-host names another host in the answers to searches, as a lying router would.
"""

import http.server
import socket
import struct
import sys
import threading
import time

SSDP_GROUP, SSDP_PORT, HTTP_PORT, PMP_PORT = "239.255.255.250", 1900, 5000, 5351
SERVICE = "urn:schemas-upnp-org:service:WANIPConnection:1"


def say(*words):
    print(time.strftime("%H:%M:%S"), *words, flush=True)


def field(body, name):
    start = body.find(f"<{name}>")
    if start < 0:
        return ""
    start += len(name) + 2
    return body[start : body.find("<", start)]


def ssdp(address, location_host):
    socket_ = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    socket_.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    socket_.bind(("", SSDP_PORT))
    group = socket.inet_aton(SSDP_GROUP) + socket.inet_aton(address)
    socket_.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, group)
    while True:
        data, sender = socket_.recvfrom(2048)
        if not data.startswith(b"M-SEARCH"):
            continue
        say("search from", sender[0])
        answer = (
            "HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=120\r\n"
            "ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n"
            f"LOCATION: http://{location_host}:{HTTP_PORT}/root.xml\r\n\r\n"
        )
        socket_.sendto(answer.encode(), sender)


class Upnp(http.server.BaseHTTPRequestHandler):
    only_permanent = False
    outside = "81.2.3.4"

    def log_message(self, *args):
        pass

    def answer(self, status, body):
        self.send_response(status)
        self.send_header("Content-Type", 'text/xml; charset="utf-8"')
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body.encode())

    def do_GET(self):
        say("description to", self.client_address[0])
        self.answer(
            200,
            "<?xml version=\"1.0\"?><root><device><deviceList><device><deviceList><device>"
            f"<serviceList><service><serviceType>{SERVICE}</serviceType>"
            "<controlURL>/ctl</controlURL></service></serviceList>"
            "</device></deviceList></device></deviceList></device></root>",
        )

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode()
        action = self.headers.get("SOAPAction", "").strip('"').rsplit("#", 1)[-1]
        say(
            action,
            field(body, "NewProtocol"),
            field(body, "NewExternalPort"),
            field(body, "NewInternalClient"),
            field(body, "NewLeaseDuration"),
        )
        if action == "GetExternalIPAddress":
            inner = f"<NewExternalIPAddress>{self.outside}</NewExternalIPAddress>"
        elif self.only_permanent and action == "AddPortMapping" and field(body, "NewLeaseDuration") != "0":
            fault = "<s:Fault><detail><UPnPError><errorCode>725</errorCode></UPnPError></detail></s:Fault>"
            return self.answer(500, f"<s:Envelope><s:Body>{fault}</s:Body></s:Envelope>")
        else:
            inner = ""
        response = f"<u:{action}Response xmlns:u=\"{SERVICE}\">{inner}</u:{action}Response>"
        self.answer(200, f"<s:Envelope><s:Body>{response}</s:Body></s:Envelope>")


def pmp(outside, most_lifetime):
    socket_ = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    socket_.bind(("", PMP_PORT))
    start = time.time()
    while True:
        data, sender = socket_.recvfrom(64)
        epoch = int(time.time() - start)
        if data == b"\0\0":
            say("NAT-PMP address to", sender[0])
            socket_.sendto(struct.pack(">BBHI4s", 0, 128, 0, epoch, socket.inet_aton(outside)), sender)
            continue
        if len(data) != 12 or data[0] != 0 or data[1] not in (1, 2):
            continue
        _, op, _, internal, external, lifetime = struct.unpack(">BBHHHI", data)
        say("NAT-PMP", "UDP" if op == 1 else "TCP", internal, external, lifetime)
        granted = min(lifetime, most_lifetime)
        port = internal + 30000 if granted else 0
        socket_.sendto(struct.pack(">BBHIHHI", 0, 128 + op, 0, epoch, internal, port, granted), sender)


def main(arguments):
    if not arguments or arguments[0].startswith("--"):
        sys.exit(__doc__)
    address, options = arguments[0], arguments[1:]

    def value(name, default):
        return options[options.index(name) + 1] if name in options else default

    Upnp.only_permanent = "--only-permanent" in options
    Upnp.outside = value("--outside", Upnp.outside)
    threads = []
    if "--no-upnp" not in options:
        server = http.server.ThreadingHTTPServer((address, HTTP_PORT), Upnp)
        threads.append(threading.Thread(target=server.serve_forever))
        threads.append(threading.Thread(target=ssdp, args=(address, value("--location-host", address))))
    if "--no-pmp" not in options:
        threads.append(threading.Thread(target=pmp, args=(Upnp.outside, int(value("--lifetime", 7200)))))
    for thread in threads:
        thread.daemon = True
        thread.start()
    say("router at", address)
    while True:
        time.sleep(3600)


if __name__ == "__main__":
    main(sys.argv[1:])
