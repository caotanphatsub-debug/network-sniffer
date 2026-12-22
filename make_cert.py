"""
make_cert.py - Tạo chứng chỉ TLS tự ký cho Server (server.crt + server.key).

    python make_cert.py --ip 100.101.102.103 --ip 192.168.1.50

Chép server.crt sang máy Client (khóa server.key chỉ giữ trên Server, không chia sẻ).
Cần thư viện `cryptography` (pip install cryptography) hoặc lệnh `openssl` có sẵn.
"""
import argparse
import datetime
import ipaddress
import os
import shutil
import subprocess
import sys


def with_cryptography(args, crt, key):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    private = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "sniffer-server")])
    san = [x509.DNSName("localhost"), x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]
    san += [x509.DNSName(d) for d in args.dns]
    san += [x509.IPAddress(ipaddress.ip_address(i)) for i in args.ip]
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(private.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=args.days))
            .add_extension(x509.SubjectAlternativeName(san), critical=False)
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .sign(private, hashes.SHA256()))
    with open(key, "wb") as f:
        f.write(private.private_bytes(serialization.Encoding.PEM,
                                      serialization.PrivateFormat.PKCS8,
                                      serialization.NoEncryption()))
    with open(crt, "wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))


def with_openssl(args, crt, key):
    san = ["DNS:localhost", "IP:127.0.0.1"] + [f"DNS:{d}" for d in args.dns] + [f"IP:{i}" for i in args.ip]
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                    "-keyout", key, "-out", crt, "-days", str(args.days),
                    "-subj", "/CN=sniffer-server", "-addext", "subjectAltName=" + ",".join(san)],
                   check=True)


def main():
    ap = argparse.ArgumentParser(description="Tạo chứng chỉ TLS tự ký")
    ap.add_argument("--ip", action="append", default=[], help="IP của server (có thể lặp lại)")
    ap.add_argument("--dns", action="append", default=[], help="Tên miền của server")
    ap.add_argument("--days", type=int, default=365)
    ap.add_argument("--out-dir", default=".")
    args = ap.parse_args()
    crt = os.path.join(args.out_dir, "server.crt")
    key = os.path.join(args.out_dir, "server.key")
    try:
        with_cryptography(args, crt, key)
    except ImportError:
        if shutil.which("openssl"):
            with_openssl(args, crt, key)
        else:
            sys.exit("Cần cài thư viện:  pip install cryptography  (hoặc cài OpenSSL).")
    try:
        os.chmod(key, 0o600)
    except OSError:
        pass
    print(f"Đã tạo {crt} và {key}")
    print("Chép server.crt sang máy Client; KHÔNG chia sẻ server.key.")


if __name__ == "__main__":
    main()
