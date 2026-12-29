if [ -d /run/systemd/system ]; then
    systemctl daemon-reload || true
    if [ "$1" -eq 1 ]; then
        echo "Start Ashwire: sudo systemctl enable --now ashwire"
        echo "Then open https://$(hostname):8443. The code for the first account: sudo cat /etc/ashwire/setup_code"
        echo "The firewall has to let port 8443 in: sudo firewall-cmd --permanent --add-port=8443/tcp && sudo firewall-cmd --reload"
    fi
fi
exit 0
