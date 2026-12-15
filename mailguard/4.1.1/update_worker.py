#!/usr/bin/python3
"""Dedicated systemd updater: fixed root-only bridge, no code from browser executed."""
import os
os.execv('/usr/bin/python3',['/usr/bin/python3','-I','/usr/local/lib/iptm-mailguard-backup/backup_admin.py','web-worker'])
