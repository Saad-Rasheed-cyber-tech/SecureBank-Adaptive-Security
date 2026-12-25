"""Minimal standards-compliant PDF 1.4 transaction receipt generator (zero external dependencies)."""


def _pdf_escape(text: str) -> str:
    return (text or "").replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def build_transaction_receipt_pdf(receipt: dict) -> bytes:
    lines = [
        ("Secure Bank", 18, True),
        ("Official Transaction Receipt", 12, False),
        ("-" * 64, 10, False),
        (f"Reference Number:    {receipt['reference']}", 10, False),
        (f"Transaction ID:      {receipt['id']}", 10, False),
        (f"Date & Time (UTC):   {receipt['timestamp']}", 10, False),
        (f"Transaction Type:    {receipt['kind_label']}", 10, False),
        (f"Status:              {receipt['status']}", 10, True),
        ("-" * 64, 10, False),
        (f"From Account:        {receipt['from_account_masked']}", 10, False),
        (f"To / Beneficiary:    {receipt['to_label']}", 10, False),
        (f"Amount:              PKR {receipt['amount']}", 12, True),
        (f"Bank Charges:        PKR {receipt['fee']}", 10, False),
        (f"Total Debited:       PKR {receipt['total']}", 11, True),
        (f"Description:         {receipt.get('note') or '-'}", 10, False),
        ("-" * 64, 10, False),
        (f"Authorization Seal:  {receipt['auth_seal']}", 9, False),
        ("This is an electronically generated bank receipt.", 8, False),
    ]

    stream_cmds = ["BT"]
    y = 750
    for text, size, bold in lines:
        font = "/F2" if bold else "/F1"
        stream_cmds.append(f"{font} {size} Tf")
        stream_cmds.append(f"1 0 0 1 52 {y} Tm")
        stream_cmds.append(f"({_pdf_escape(text)}) Tj")
        y -= (size + 9)
    stream_cmds.append("ET")
    stream_bytes = "\n".join(stream_cmds).encode("latin-1", errors="replace")

    objs = [
        b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n",
        b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n",
        b"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R "
        b"/Resources << /Font << /F1 5 0 R /F2 6 0 R >> >> >>\nendobj\n",
        f"4 0 obj\n<< /Length {len(stream_bytes)} >>\nstream\n".encode() + stream_bytes + b"\nendstream\nendobj\n",
        b"5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>\nendobj\n",
        b"6 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Courier-Bold >>\nendobj\n",
    ]

    out = bytearray(b"%PDF-1.4\n")
    offsets = [0]
    for obj in objs:
        offsets.append(len(out))
        out.extend(obj)
    xref_pos = len(out)
    out.extend(f"xref\n0 {len(objs) + 1}\n0000000000 65535 f \n".encode())
    for off in offsets[1:]:
        out.extend(f"{off:010d} 00000 n \n".encode())
    out.extend(f"trailer\n<< /Size {len(objs) + 1} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode())
    return bytes(out)
