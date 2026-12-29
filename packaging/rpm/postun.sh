if [ -d /run/systemd/system ]; then
    systemctl daemon-reload || true
    if [ "$1" -ge 1 ]; then systemctl try-restart ashwire.service || true; fi
fi
exit 0
