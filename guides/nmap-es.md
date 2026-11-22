# Guía Operativa de Nmap — Reconocimiento, Puertos, NSE y Evasión

Documento de doctrina operativa para THEOVERCODE / SEGURIDAD. Creado en octubre de 2026.
Nmap 7.98 está instalado en WSL Ubuntu (`/usr/bin/nmap`) con 612 scripts NSE en `/usr/share/nmap/scripts/`.

---

## 1. El papel de Nmap en nuestro stack

En nuestro arsenal tenemos herramientas como `subfinder`, `dnsx`, `naabu`, `masscan`, `httpx` y `nuclei`.

- **`naabu` y `masscan`** son velocistas: escanean 65.535 puertos en segundos enviando paquetes SYN en masa. Su límite: solo te dicen "el puerto 8443 está abierto". No saben qué versión corre, qué certificado SSL tiene, ni si hay un bug en el servicio.
- **`httpx`** analiza páginas web (HTTP/HTTPS): título, código de estado, tecnologías. Su límite: está ciego ante todo lo que no sea web (bases de datos, SSH, SMB, Redis, Kubernetes, puertos administrativos no HTTP).
- **`nmap`** es el auditor de profundidad: negocia con el servicio, extrae banners, ejecuta scripts en Lua (NSE), identifica el sistema operativo exacto y analiza cómo responde el firewall.

> **Regla de oro de eficiencia:** Nunca lances `nmap -p- -sV target.com` a ciegas contra rangos enormes (tardará horas y saltarán alarmas). Lanza `naabu` primero para descubrir los puertos abiertos en 10 segundos, y pasa **solo esos puertos** a `nmap` para la auditoría forense.

---

## 2. Los 6 estados de un puerto según Nmap

Nmap no solo dice "abierto" o "cerrado". Clasifica las respuestas en 6 estados que te revelan la configuración de red del objetivo:

| Estado | Qué significa técnicamente | Qué te dice de la defensa |
|---|---|---|
| `open` | La aplicación aceptó la conexión (respondió SYN/ACK en TCP o data en UDP). | Servicio activo y expuesto. Objetivo prioritario. |
| `closed` | No hay aplicación escuchando, pero el host respondió con un RST/ACK. | El host está vivo. **No hay firewall** bloqueando este puerto. |
| `filtered` | Nmap no recibió respuesta o recibió un paquete ICMP de error (tipo 3, código 1, 2, 3, 9, 10 o 13). | Un firewall, router con ACL o WAF está descartando o bloqueando los paquetes. |
| `unfiltered` | El puerto responde al sondeo (típico en ACK scan `-sA`), pero Nmap no sabe si está abierto o cerrado. | El firewall permite pasar los paquetes; se usa para mapear reglas de filtrado stateful. |
| `open\|filtered` | El puerto no responde o la respuesta es ambigua (típico en UDP `-sU` o scans FIN/Null/Xmas). | Nmap no puede saber si el puerto está abierto o si un firewall descarta el paquete sin avisar. |
| `closed\|filtered` | Nmap no puede determinar si el puerto está cerrado o filtrado (scans de idle IP ID). | La respuesta no permite distinguir entre ambas opciones. |

---

## 3. Técnicas de escaneo de puertos

Para la mayoría de estas técnicas necesitas privilegios de administrador en WSL (`sudo nmap`):

### 3.1. TCP SYN Scan (`-sS`) — El estándar por defecto
- **Cómo funciona:** Envía un paquete SYN. Si recibe SYN/ACK, envía RST inmediatamente para no completar la conexión (half-open).
- **Ventajas:** Rápido, no satura los sockets del servidor, no abre sesión completa y en muchas aplicaciones web antiguas no genera log de nivel de aplicación.
- **Uso:** `sudo nmap -sS -p 22,80,443 <target>`

### 3.2. TCP Connect Scan (`-sT`) — Sin privilegios raw
- **Cómo funciona:** Utiliza la llamada al sistema `connect()` del sistema operativo y completa el handshake de 3 vías (SYN -> SYN/ACK -> ACK).
- **Cuándo usarlo:** Cuando ejecutas Nmap sin permisos de root o a través de ciertos proxies SOCKS.
- **Inconveniente:** Más lento y genera logs de conexión completa en todos los servicios.

### 3.3. UDP Scan (`-sU`) — El cuadrante olvidado
- **Cómo funciona:** Envía paquetes UDP vacíos (o específicos por protocolo). Si no hay respuesta tras reintentos, marca `open|filtered`. Si recibe ICMP port unreachable, está `closed`.
- **Importancia:** En auditorías de infraestructura externa, los servicios UDP suelen estar desprotegidos:
  - Puerto 53: DNS
  - Puerto 161/162: SNMP (lectura de datos de red con comunidades por defecto como `public`)
  - Puerto 123: NTP (amplificación y monlist)
  - Puerto 500/4500: IPSec VPN
- **Optimización:** UDP es lento porque el kernel de Linux limita las respuestas ICMP a 1 por segundo. **Siempre acota los puertos:**
  ```bash
  sudo nmap -sU -p 53,123,161,500,4500 -sV <target>
  ```

### 3.4. TCP ACK Scan (`-sA`) — Mapeo de cortafuegos
- **Cómo funciona:** Envía paquetes con solo la bandera ACK activada.
- **Interpretación:**
  - Si el puerto responde con RST: el paquete atravesó el firewall -> Estado `unfiltered`.
  - Si no responde o devuelve ICMP error: el firewall lo bloqueó -> Estado `filtered`.
- **Para qué sirve:** No te dice qué puertos están abiertos, pero te dibuja con exactitud qué puertos permite pasar el firewall stateful.

### 3.5. Scans Furtivos RFC 793 (Null `-sN`, FIN `-sF`, Xmas `-sX`)
- **Cómo funciona:** Envían paquetes anómalos (sin banderas en Null, con FIN en FIN scan, o con FIN, PSH y URG encendidos como un árbol de navidad en Xmas).
- **Comportamiento:** Según el estándar TCP RFC 793, cualquier puerto cerrado debe responder con RST, mientras que los puertos abiertos deben ignorar el paquete.
- **Efectividad:** Funciona contra sistemas UNIX/Linux/BSD que cumplen estrictamente RFC 793 para atravesar firewalls no stateful. En Windows no funciona (responde RST a todo).

---

## 4. Host Discovery (Descubrimiento de sistemas)

Antes de escanear puertos, Nmap comprueba si el equipo destino está encendido. Si cree que está apagado, no escanea nada.

### 4.1. El flag obligatorio: `-Pn` (No ping)
- **Regla:** En cualquier auditoría externa o cloud (AWS, Azure, Cloudflare, Hetzner), **usa siempre `-Pn`**.
- **Por qué:** Casi todos los proveedores y firewalls bloquean los paquetes ICMP Echo Request (el `ping` clásico). Si no pones `-Pn`, Nmap creerá que el servidor está caído y abortará el escaneo sin probar ningún puerto.

### 4.2. Sondeos Ping avanzados cuando quieres descubrir subredes
Si estás escaneando un rango CIDR (ej. `192.168.1.0/24` o `10.0.0.0/16`) y quieres saber qué IPs existen sin escanear puertos:
- `-sn`: Sondeo ping exclusivo (desactiva el análisis de puertos).
- `-PE`: ICMP Echo Request clásico.
- `-PS22,80,443`: Envía paquetes TCP SYN a esos puertos. Si responde RST o SYN/ACK, el host está vivo.
- `-PA80,443`: Envía paquetes TCP ACK. Excelente para atravesar firewalls que bloquean SYN pero no filtran ACK.
- `-PU53,161`: Envía sondas UDP ping.

Ejemplo para descubrir hosts vivos en un rango saltándose filtros ICMP:
```bash
sudo nmap -sn -PS22,80,443,8080 -PA80,443 192.168.1.0/24 -oG vivos.gnmap
```

---

## 5. Detección de versiones (`-sV`) y Sistema Operativo (`-O`)

### 5.1. Versiones de servicios (`-sV`)
Nmap se conecta al puerto abierto y consulta su base de datos `nmap-service-probes` enviando solicitudes específicas para extraer el nombre y versión del software (ej. `Apache 2.4.52`, `OpenSSH 8.9p1 Ubuntu`).

- `--version-intensity <0-9>`: Nivel de exhaustividad de las sondas (defecto 7).
  - `--version-light` (intensidad 2): Mucho más rápido, prueba solo las sondas más comunes.
  - `--version-all` (intensidad 9): Prueba absolutamente todas las sondas contra cada puerto.
- `--version-trace`: Muestra en pantalla el intercambio exacto de paquetes (ideal para depurar protocolos raros).

### 5.2. Huella del Sistema Operativo (`-O`)
Envía una docena de paquetes TCP, UDP e ICMP con opciones específicas (tamaño de ventana TCP, opciones de cabecera, flags reservados, orden de opciones) y compara las respuestas contra miles de firmas conocidas en `nmap-os-db`.
- `--osscan-guess` / `--fuzzy`: Si no hay coincidencia exacta del 100%, muestra la estimación más probable.
- `--osscan-limit`: Solo intenta detectar el SO si hay al menos un puerto abierto y un puerto cerrado (condición necesaria para alta precisión).

---

## 6. Nmap Scripting Engine (NSE) — El multiplicador

WSL cuenta con **612 scripts** escritos en Lua en `/usr/share/nmap/scripts/`.

### 6.1. Categorías de scripts
- `default` (`-sC`): Rápidos, seguros y con bajo volumen de tráfico. Saca certificados SSL, métodos HTTP permitidos, nombres NetBIOS, etc.
- `discovery`: Enumera recursos públicos (directorios, shares SMB, exports NFS, DNS zone transfers).
- `safe`: Scripts garantizados para no provocar caídas de servicio ni bloqueos.
- `vuln`: Comprueba si el servicio está afectado por vulnerabilidades y CVEs conocidos.
- `auth`: Comprueba mecanismos de autenticación (contraseñas por defecto, accesos anónimos).
- `intrusive`: Puede generar caídas o alertar agresivamente a sistemas de monitorización.
- `exploit`: Intenta explotar activamente la vulnerabilidad.

### 6.2. Scripts imprescindibles en auditorías reales

#### SSL / TLS y Certificados:
```bash
sudo nmap -p 443 --script "ssl-cert,ssl-enum-ciphers" <target>
```
*Te da el Subject Alternative Name (SAN) del certificado (descubre subdominios ocultos del cliente) y las suites criptográficas débiles.*

#### SMB / Windows (Puertos 445, 139):
```bash
sudo nmap -p 445 --script "smb-enum-shares,smb-enum-users,smb-security-mode,smb-protocols" <target>
```
*Detecta si SMBv1 está activo, si se permite sesión nula (null session) y qué carpetas compartidas están abiertas.*

#### Bases de Datos y Caches expuestas:
```bash
# Redis sin contraseña (puerto 6379)
sudo nmap -p 6379 --script "redis-info" <target>

# MySQL / MariaDB (puerto 3306)
sudo nmap -p 3306 --script "mysql-info,mysql-empty-password" <target>

# MongoDB (puerto 27017)
sudo nmap -p 27017 --script "mongodb-info" <target>
```

#### Detección automática de CVEs con `vulners.nse`:
El script `vulners.nse` (ya instalado en tu WSL) consulta la base de datos de Vulners con el software y versión exacta detectados por `-sV`, devolviendo los CVEs y enlaces directos a exploits:
```bash
sudo nmap -sV --script vulners -p 21,22,80,443,8080 <target>
```

---

## 7. Evasión de Firewalls, WAFs e IDS/IPS

Técnicas documentadas en el manual oficial y tratadas en auditorías de red para cuando hay defensas activas:

### 7.1. Fragmentación de paquetes (`-f`, `--mtu`)
- **Mecanismo:** Divide las cabeceras TCP en fragmentos IP de 8 bytes (`-f`) o de 16/24/32 bytes (`--mtu 16`).
- **Impacto:** Obliga a los filtros de paquetes simples e inspecciones stateless a reensamblar los paquetes antes de decidir. Si el firewall no reensambla o su cola se satura, el paquete pasa sin ser inspeccionado.

### 7.2. Señuelos / Decoys (`-D`)
- **Mecanismo:** Envía paquetes de escaneo intercalando tu IP real con múltiples IPs falsas:
  ```bash
  sudo nmap -sS -D RND:10,ME -p 80,443 <target>
  ```
- **Impacto:** En los registros del firewall y en el SIEM del SOC del cliente aparecen 11 IPs distintas escaneando los mismos puertos a la vez. No pueden bloquearte fácilmente sin arriesgarse a bloquear tráfico legítimo, y tu IP real queda camuflada entre el ruido.

### 7.3. Spoofing de puerto origen (`-g` o `--source-port`)
- **Mecanismo:** Fuerza a Nmap a enviar todos sus paquetes desde un puerto local específico:
  ```bash
  sudo nmap -sS -g 53 -p 80,443,8080 <target>
  ```
- **Impacto:** Muchos firewalls antiguos o reglas mal redactadas tienen excepciones permisivas para el tráfico originado en el puerto `53` (DNS) o `88` (Kerberos), asumiendo que son respuestas legítimas.

### 7.4. Padding de datos (`--data-length`)
- **Mecanismo:** Por defecto, los paquetes TCP SYN de Nmap tienen un payload de 0 bytes. Algunos IDS tienen firmas automáticas que detectan paquetes SYN vacíos en masa.
  ```bash
  sudo nmap -sS --data-length 25 <target>
  ```
- **Impacto:** Añade 25 bytes aleatorios de datos al paquete, rompiendo firmas de longitud fija basadas en paquetes vacíos.

### 7.5. Verificación de inspección profunda (`--badsum`)
- **Mecanismo:** Envía paquetes TCP/UDP con una suma de comprobación (checksum) inválida.
- **Impacto:** Cualquier host o sistema operativo real descarta el paquete a nivel de pila IP y nunca responde. Sin embargo, si un firewall o WAF intermedio responde con un RST o responde a la petición, **has demostrado la presencia de un dispositivo de inspección activa en la ruta**.

### 7.6. Control de tiempos y cadencia
- Plantillas de tiempo: `-T0` (Paranoid), `-T1` (Sneaky), `-T2` (Polite), `-T3` (Normal), `-T4` (Aggressive), `-T5` (Insane).
- Para evadir umbrales de rate-limiting (reglas tipo "más de 10 paquetes por segundo = ban"):
  ```bash
  sudo nmap -sS -T2 --scan-delay 1s --max-rate 5 <target>
  ```

---

## 8. Gestión de Salida y Ficheros

Nmap soporta 5 formatos de salida. La regla estándar en cualquier auditoría es usar siempre **`-oA`**:

```bash
sudo nmap -Pn -sS -sV -sC -O -oA recon/target/nmap-deep target.com
```

Esto crea 3 archivos con el mismo prefijo:
1. `nmap-deep.nmap`: Salida interactiva tradicional, pensada para lectura humana.
2. `nmap-deep.gnmap`: Formato Grepable. Todo el resultado de un host cabe en una sola línea. Ideal para comandos de terminal (`grep`, `awk`, `cut`).
3. `nmap-deep.xml`: Salida en XML estructurado. Es el estándar universal para interoperar con herramientas en Python, Go o bases de datos de reporte.

### Parseo rápido del fichero Grepable (`.gnmap`):
```bash
# Extraer solo las IPs que tienen puertos abiertos:
grep "Status: Up" recon/target/nmap-deep.gnmap | cut -d ' ' -f 2

# Extraer pares IP:PUERTO abiertos:
grep "/open/" recon/target/nmap-deep.gnmap | awk '{print $2}'
```

---

## 9. El Pipeline Combinado: Cómo encajar Nmap con nuestro arsenal

```
               [ subfinder + dnsx + shodan ]
                             │
                      Lista de IPs/Hosts
                             │
                   [ naabu / masscan ]
             (Descubrimiento veloz de puertos)
                             │
                      Pares IP:PUERTOS
                             │
                   [ Nmap WSL Dirigido ]
                (-sS -sV -sC -O -oA output)
                             │
              ┌──────────────┴──────────────┐
              ▼                             ▼
       Servicios Web               Servicios Infra
      (80, 443, 8080...)         (SSH, SMB, DB, Redis)
              │                             │
     [ httpx -tech-detect ]         [ NSE Scripts dedicados ]
              │                             │
    [ katana + nuclei ]             [ hunt-* de Fase 3 ]
```

### Receta 1: Del subdominio a Nmap en 3 líneas
```bash
# 1. Encontrar hosts vivos
subfinder -d objetivo.com -silent | dnsx -silent -a -resp-only | sort -u > ips.txt

# 2. Naabu escanea 1000 puertos en segundos y llama a Nmap automáticamente
naabu -l ips.txt -top-ports 1000 -rate 1500 -nmap-cli 'sudo nmap -sV -sC -O -oA nmap-results'
```

### Receta 2: Alimentar httpx y nuclei desde los resultados de Nmap
```bash
# Extraer todos los puertos web descubiertos por Nmap y enviarlos a httpx
cat nmap-results.gnmap | grep "/open/tcp//http" | awk '{print $2}' | httpx -silent -title -tech-detect | anew web-targets.txt

# Lanzar nuclei solo sobre la superficie web validada
nuclei -l web-targets.txt -t ~/nuclei-templates/ -severity critical,high
```

---

## 10. Chuleta Rápida de Comandos para el Día a Día

```bash
# 1. Escaneo rápido de reconocimiento (Top 100 puertos + versiones)
sudo nmap -Pn -sS --top-ports 100 -sV -oA recon/top100 <target>

# 2. Escaneo forense completo de un servidor crítico (Todos los puertos)
sudo nmap -Pn -sS -p- -sV -sC -O -T4 -oA recon/full-audit <target>

# 3. Escaneo con camuflaje de señuelos (Decoys) y puerto DNS
sudo nmap -Pn -sS -D RND:10,ME -g 53 -p 80,443,8080,8443 <target>

# 4. Auditoría de vulnerabilidades con NSE (Vulners + safe vulns)
sudo nmap -Pn -sV --script "vulners,vuln and safe" -p 21,22,80,443,8080 <target>

# 5. Escaneo UDP de puertos críticos de red
sudo nmap -Pn -sU -sV -p 53,123,161,500,4500 -oA recon/udp-critical <target>

# 6. Descubrir subred sin tocar puertos (Ping TCP SYN/ACK)
sudo nmap -sn -PS22,80,443 -PA80,443 <subred/24> -oG recon/hosts-vivos.gnmap
```
