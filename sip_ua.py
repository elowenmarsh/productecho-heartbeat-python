#!/usr/bin/env python3
"""Fleet-node SIP UA test piece: INVITE own LiveKit number, ACK, RTP PCMU + DTMF, count inbound RTP, BYE.
Run on a node with outbound UDP (e.g. Wispbyte). Stdlib only.
Usage: sip_ua.py --sip-ip 161.115.183.247 --public-ip 78.154.103.28 --rtp-port 16077 --dtmf 123456 --seconds 12
"""
import argparse, socket, ssl, struct, time, uuid, re, sys

HOST = "3yiiwdagwfh.sip.livekit.cloud"
NUM = "+12068644244"

def parse_sdp_media(sdp):
    ip = None; port = None; pt = 0
    for line in sdp.splitlines():
        if line.startswith("c=IN IP4 "): ip = line.split()[-1].strip()
        if line.startswith("m=audio "):
            p = line.split(); port = int(p[1])
            pts = p[3:]
            pt = 0 if "0" in pts else int(pts[0])
    return ip, port, pt

def rtp_packet(pt, seq, ts, ssrc, payload, marker=0):
    return struct.pack("!BBHII", 0x80, (marker << 7) | pt, seq & 0xffff, ts & 0xffffffff, ssrc) + payload

def dtmf_payload(digit, end=False, duration=800):
    code = {"*":10, "#":11}.get(digit, int(digit) if digit.isdigit() else 0)
    return struct.pack("!BBH", code, (0x80 if end else 0) | 10, duration)

def recv_sip(sock, timeout=10):
    sock.settimeout(timeout); data = b""; t0 = time.time()
    while time.time() - t0 < timeout:
        try: chunk = sock.recv(8192)
        except socket.timeout: break
        except (ConnectionResetError, OSError) as e:
            # Peer reset (observed 2026-12-16 on Wispbyte run): report, don't crash.
            return data.decode(errors="ignore") + f"\n[recv error: {type(e).__name__}: {e}]"
        if not chunk: break
        data += chunk
        txt = data.decode(errors="ignore")
        # complete when final response with full body arrived
        m = re.search(r"Content-Length: (\d+)", txt)
        head, _, body = txt.partition("\r\n\r\n")
        if "SIP/2.0 200" in txt and m and len(body.encode()) >= int(m.group(1)): break
        if re.search(r"SIP/2\.0 [4-6]\d\d", txt): break
    return data.decode(errors="ignore")

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--sip-ip", required=True)
    ap.add_argument("--public-ip", required=True)
    ap.add_argument("--rtp-port", type=int, default=16077)
    ap.add_argument("--dtmf", default="123456")
    ap.add_argument("--seconds", type=int, default=12)
    ap.add_argument("--tls", action="store_true", help="TLS to 5061")
    ap.add_argument("--sip-port", type=int, default=0)
    a = ap.parse_args()

    rtp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    rtp.bind(("0.0.0.0", a.rtp_port)); rtp.settimeout(0.02)

    callid = str(uuid.uuid4()); branch = "z9hG4bK" + uuid.uuid4().hex[:12]; tag = uuid.uuid4().hex[:8]
    sdp = (f"v=0\r\no=ua 1 1 IN IP4 {a.public_ip}\r\ns=ua\r\nc=IN IP4 {a.public_ip}\r\nt=0 0\r\n"
           f"m=audio {a.rtp_port} RTP/AVP 0 101\r\na=rtpmap:0 PCMU/8000\r\n"
           "a=rtpmap:101 telephone-event/8000\r\na=fmtp:101 0-16\r\na=sendrecv\r\n")
    inv = (f"INVITE sip:{NUM}@{HOST};transport=tcp SIP/2.0\r\nVia: SIP/2.0/TCP {a.public_ip}:5060;branch={branch}\r\n"
           f"From: <sip:ua@{a.public_ip}>;tag={tag}\r\nTo: <sip:{NUM}@{HOST}>\r\n"
           f"Call-ID: {callid}\r\nCSeq: 1 INVITE\r\nContact: <sip:ua@{a.public_ip}:5060;transport=tcp>\r\n"
           f"Max-Forwards: 70\r\nContent-Type: application/sdp\r\nContent-Length: {len(sdp)}\r\n\r\n{sdp}")
    port=a.sip_port or (5061 if a.tls else 5060)
    raw=socket.create_connection((a.sip_ip, port), timeout=5)
    s=ssl.create_default_context().wrap_socket(raw, server_hostname=HOST) if a.tls else raw
    s.sendall(inv.encode())
    resp = recv_sip(s, 15)
    print("\n".join(l for l in resp.splitlines() if l.startswith(("SIP/2.0", "Contact:"))), flush=True)
    if "SIP/2.0 200" not in resp:
        print("FAIL no 200"); return 1
    to_tag = re.search(r"To:.*tag=([^;\r\n]+)", resp)
    contact = re.search(r"Contact: <([^>]+)>", resp)
    _, _, answer_sdp = resp.partition("\r\n\r\n")
    rip, rport, pt = parse_sdp_media(answer_sdp)
    print(f"media -> {rip}:{rport} pt={pt}", flush=True)
    uri = contact.group(1) if contact else f"sip:{NUM}@{HOST}"
    ack = (f"ACK {uri} SIP/2.0\r\nVia: SIP/2.0/TCP {a.public_ip}:5060;branch=z9hG4bK{uuid.uuid4().hex[:12]}\r\n"
           f"From: <sip:ua@{a.public_ip}>;tag={tag}\r\nTo: <sip:{NUM}@{HOST}>;tag={to_tag.group(1) if to_tag else ''}\r\n"
           f"Call-ID: {callid}\r\nCSeq: 1 ACK\r\nMax-Forwards: 70\r\nContent-Length: 0\r\n\r\n")
    s.sendall(ack.encode()); print("ACK sent", flush=True)

    ssrc = uuid.uuid4().int & 0xffffffff; seq = 0; ts = 0; sent = 0; got = 0; got_bytes = 0
    silence = b"\xff" * 160  # PCMU 20ms
    digits = list(a.dtmf); t0 = time.time(); next_dtmf = t0 + 3
    while time.time() - t0 < a.seconds:
        if digits and time.time() >= next_dtmf:
            d = digits.pop(0)
            for i in range(5):
                rtp.sendto(rtp_packet(101, seq, ts, ssrc, dtmf_payload(d, end=(i == 4), duration=160 * (i + 1))), (rip, rport))
                seq += 1; sent += 1; time.sleep(0.02)
            ts += 800; next_dtmf = time.time() + 0.6
            print(f"DTMF {d} sent", flush=True)
        else:
            rtp.sendto(rtp_packet(pt, seq, ts, ssrc, silence), (rip, rport))
            seq += 1; ts += 160; sent += 1; time.sleep(0.02)
        try:
            while True:
                data, _ = rtp.recvfrom(4096); got += 1; got_bytes += len(data)
        except (socket.timeout, BlockingIOError):
            pass
    print(f"RTP sent={sent} recv={got} recv_bytes={got_bytes}", flush=True)
    bye = (f"BYE {uri} SIP/2.0\r\nVia: SIP/2.0/TCP {a.public_ip}:5060;branch=z9hG4bK{uuid.uuid4().hex[:12]}\r\n"
           f"From: <sip:ua@{a.public_ip}>;tag={tag}\r\nTo: <sip:{NUM}@{HOST}>;tag={to_tag.group(1) if to_tag else ''}\r\n"
           f"Call-ID: {callid}\r\nCSeq: 2 BYE\r\nMax-Forwards: 70\r\nContent-Length: 0\r\n\r\n")
    s.sendall(bye.encode()); print(recv_sip(s, 5).splitlines()[:1], flush=True)
    print("MEDIA_OK" if got > 0 else "MEDIA_NO_INBOUND_RTP")
    return 0 if got > 0 else 2

if __name__ == "__main__":
    sys.exit(main())
