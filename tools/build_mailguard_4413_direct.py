"""Compatibility entry point for the MailGuard 4.4.13 QA updater."""
from build_mailguard_direct import main

if __name__ == "__main__":
    main("4.4.13", audited_digest="ab29ea531e4528ff75a256b0bde6f4dd8d78a23f0e231961c355047e0903cf3d")
