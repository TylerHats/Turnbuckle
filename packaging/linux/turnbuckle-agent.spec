Name:           turnbuckle-agent
Version:        %{_tb_version}
Release:        1%{?dist}
Summary:        Turnbuckle Multi-Tenant Enterprise WireGuard VPN Agent & Tray
License:        AGPL-3.0-or-later
Requires:       wireguard-tools, iproute

%description
Enterprise WireGuard VPN & Zero-Trust endpoint daemon and system tray client.

%install
mkdir -p %{buildroot}/usr/local/bin %{buildroot}/lib/systemd/system %{buildroot}/etc/xdg/autostart
install -m 0755 %{_sourcedir}/turnbuckle-agent %{buildroot}/usr/local/bin/turnbuckle-agent
install -m 0755 %{_sourcedir}/turnbuckle-tray %{buildroot}/usr/local/bin/turnbuckle-tray
install -m 0644 %{_sourcedir}/turnbuckle-agent.service %{buildroot}/lib/systemd/system/turnbuckle-agent.service
install -m 0644 %{_sourcedir}/turnbuckle-tray.desktop %{buildroot}/etc/xdg/autostart/turnbuckle-tray.desktop

%files
/usr/local/bin/turnbuckle-agent
/usr/local/bin/turnbuckle-tray
/lib/systemd/system/turnbuckle-agent.service
/etc/xdg/autostart/turnbuckle-tray.desktop

%post
systemctl daemon-reload >/dev/null 2>&1 || true
systemctl enable --now turnbuckle-agent.service >/dev/null 2>&1 || true

%preun
if [ $1 -eq 0 ]; then
  systemctl disable --now turnbuckle-agent.service >/dev/null 2>&1 || true
fi
