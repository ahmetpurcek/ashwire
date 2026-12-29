# 0 = the last version is being removed, not updated
if [ "$1" -eq 0 ] && [ -d /run/systemd/system ]; then
    systemctl disable --now ashwire.service || true
fi
exit 0
