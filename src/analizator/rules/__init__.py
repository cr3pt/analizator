# FILE: src/analizator/rules/__init__.py
"""Detection content downloaded at install time (T-042): YARA, Sigma, ATT&CK, NSRL.

Network access happens ONLY in `analizator rules update` (called by the installers); analysis
commands read the local copy and never touch the network. Everything downloaded is external,
untrusted data: archives are unpacked with path/size checks and YARA is compiled in the sandboxed
worker. The manifest records URL, version, SHA-256, size, licence and time of every source.
"""
