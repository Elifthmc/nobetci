# Lab Setup / Laboratuvar Kurulumu

> Kurulum sırasında yaşadığın sorunları ve çözümlerini bu dosyaya yaz. "Nerede takıldım, nasıl çözdüm" notları portföyün en değerli kısmıdır.

## Topology

```
VMware Workstation 17 Pro – NAT network (VMnet8)
├── Wazuh-Server   Ubuntu 26.04 LTS   4 vCPU / 6 GB RAM / 80 GB   192.168.X.10
├── W10-Victim     Windows 10         2 vCPU / 3 GB RAM           Sysmon + Wazuh agent
└── Host           Windows 11         RTX GPU                     Ollama (local LLM)
```

![Network diagram](images/network.png)

## 1. Wazuh server

- [ ] Ubuntu Server 26.04 LTS installed
- [ ] Static IP configured (netplan)
- [ ] Wazuh 5.0 all-in-one installed
- [ ] Dashboard reachable from host
- [ ] Snapshot `wazuh-kuruldu`

**Notlar / sorunlar:**

## 2. Windows endpoint

- [ ] Linked clone from clean template
- [ ] Sysmon (sysmon-modular config)
- [ ] PowerShell Script Block Logging
- [ ] Wazuh agent enrolled
- [ ] Sysmon + PowerShell channels added to agent config
- [ ] Snapshot `temiz-kurulum`

**Notlar / sorunlar:**

## 3. First detection

- [ ] Brute-force simulation (T1110)
- [ ] Alert visible in Wazuh with ATT&CK tag

![First alert](images/first-alert.png)

**Notlar / sorunlar:**

## Troubleshooting log

| Problem | Cause | Fix |
|---|---|---|
| | | |
