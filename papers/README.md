# Local papers

Drop PDFs here and read them with a `paper://` URL:

```
paper://lfp-fast-charge          -> papers/lfp-fast-charge.pdf
```

Text is extracted in memory; the PDF is never written anywhere else, and
nothing is sent over the network. Needs one optional package:

```bash
pip install pypdf          # or: pip install -e '.[pdf]'
```

Two things this deliberately refuses:

- **A name with a path in it.** `paper://../etc/passwd` is rejected. Only a
  single name resolves, inside this directory.
- **A scan with no text layer.** The error says "no extractable text ... would
  need OCR first" rather than returning an empty paper, because an empty paper
  would be reported as "no claims found" and look like the paper said nothing.

PDFs fetched from the *web* are still refused by the fetcher, which accepts only
`text/*`. That is not the same decision: bytes you already have are your own,
bytes from a host are not.
