# deteccao_de_Port_Scan
# Lab: Detecção de Port Scanning com Nmap, Tcpdump e Suricata IDS

## 1. Objetivo do Projeto

Este laboratório simula um cenário real de Reconhecimento de Rede, a primeira fase do Cyber Kill Chain. O objetivo é demonstrar como um Analista de Blue Team identifica padrões de varredura maliciosa em meio ao tráfego legítimo, utilizando ferramentas de análise forense de pacotes e sistemas de detecção de intrusão (IDS).

O foco foi identificar atividades de reconhecimento (Port Scanning) e automatizar alertas para incidentes futuros.

---

## 2. Cenário e Topologia

* **Atacante:** Kali - Simula um agente externo realizando varreduras de vulnerabilidades.
* **Alvo:** Ubuntu Server Servidor de produção rodando serviços críticos SSH, HTTP
* **Gateway:** pfSense Firewall

### Ferramentas utilizadas:

* Nmap
* Tcpdump
* Suricata
* Bash (grep, cut, sort, uniq)

---

## 3. Execução do Ataque (Reconhecimento)

No Kali Linux, realizei um scan de portas com o objetivo de identificar serviços expostos no alvo:

```bash
nmap --top-ports 100 172.16.20.100 -oG PortScanUbuntu.txt -v
```
### Explicação:

* `--top-ports 100`: Escaneia as 100 portas mais comuns
* `-oG`: Salva o resultado em formato "grepable"
* `-v`: Modo verbose

### Resultado:
<img width="826" height="528" alt="image" src="https://github.com/user-attachments/assets/36f77af1-1db6-45ba-9f2a-048fdd01f893" />

Foi identificada a porta **22/tcp (SSH)** aberta.

---

## 4. Investigação e Análise de Tráfego (Blue Team)

Durante o ataque, foi realizada a captura de pacotes no servidor alvo:

```bash
sudo tcpdump -i enp0s3 -nn -w PortScan.pcap
```
<img width="1040" height="852" alt="image" src="https://github.com/user-attachments/assets/b4190920-66c8-42fc-9bb4-100a216ce5dc" />

---

### A. Identificação de Hosts e Volume de Tráfego

Para identificar os IPs que interagiram com o servidor e detectar picos de conexão:

```bash
tcpdump -r PortScan.pcap -nn | cut -d " " -f3 | egrep -v "Request|Reply" | cut -d "." -f1,2,3,4 | sort | uniq -c
```
<img width="1115" height="301" alt="image" src="https://github.com/user-attachments/assets/628658e8-622d-44b9-8093-dc68849e6bc7" />


### Lógica:

* Lógica do comando: Filtra o tráfego IP, remove a porta, ordena os endereços e conta a recorrência de cada um.

### Insight:
IPs com contagens elevadas em curtos períodos são fortes candidatos a scanners ou ataques de negação de serviço..

---

### B. Identificação de TCP SYN Scan

Para confirmar se o comportamento era um scan de portas tipo "Stealth", filtrei os pacotes pela flag SYN:

```bash
tcpdump -r PortScan.pcap -nn | grep "\[S\]"
```
<img width="1628" height="302" alt="image" src="https://github.com/user-attachments/assets/f07652f6-1d43-44d1-a334-1e2cf83ae1a6" />

### Explicação técnica:
O grep "\[S\]" isola pacotes que tentam iniciar uma conexão (Three-way Handshake). Uma rajada desses pacotes para portas variadas sem o fechamento da conexão caracteriza o SYN Scan

---

## 5. Engenharia de Detecção (Suricata IDS)

Com base no padrão identificado, foram criadas regras personalizadas no Suricata.

### Caminho das regras:

```
/var/lib/suricata/rules/sdde.rules
```

### Regras implementadas:

```bash
# Alerta de possível SYN Scan
alert tcp any any -> any any (msg:"Possible SYN Port Scan Detected"; flags:S; detection_filter:track by_src, count 20, seconds 60; classtype:attempted-recon; sid:1000001; rev:1;)

# Alerta de possível FIN Scan
alert tcp any any -> any any (msg:"Possible FIN Port Scan Detected"; flags:F; detection_filter:track by_src, count 20, seconds 60; classtype:attempted-recon; sid:1000002; rev:1;)

# Alerta de possível XMAS Scan
alert tcp any any -> any any (msg:"Possible XMAS Port Scan Detected"; flags:FPU; detection_filter:track by_src, count 20, seconds 60; classtype:attempted-recon; sid:1000003; rev:1;)
```

---

### Validação das Assinaturas

As regras foram testadas diretamente no arquivo PCAP:

```bash
suricata -c /etc/suricata/suricata.yaml -r /home/ubuntu/PortScan.pcap
```

---

## 6. Conclusões

### Visibilidade
O uso de ferramentas de linha de comando como tcpdump permite uma análise forense precisa, identificando inclusive tráfego de ruído (como updates de sistema) versus tráfego malicioso.

### Thresholds
A configuração de detection_filter no Suricata é crucial para evitar falsos positivos, permitindo que o sistema diferencie uma conexão normal de uma varredura automatizada.


---

