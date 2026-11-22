# Guía Operativa Shodan: Capacidades, Filtros Avanzados y CLI (Workspace SEGURIDAD)

> **Perfil de cuenta:** Plan Academic / Developer (Verificado: `unlocked: true`)  
> **Límites clave del plan:** 100 Query Credits/mes, 100 Scan Credits/mes, 16 IPs en Monitor/Alerts. Filtro `vuln:` y `has_vuln:true` desbloqueados en la **interfaz web**; API/CLI optimizada vía InternetDB o sustitución por producto/versión.

---

## 1. Filtros Clave Avanzados (Sintaxis Exacta)

En Shodan, el espacio equivale a un `AND` lógico. Para exclusiones se antepone el signo menos `-` (ej. `-org:"Cloudflare, Inc."`). Las cadenas con espacios requieren comillas dobles.

### 1.1 Cazar el Origen Real detrás de Cloudflare / CDNs
Cuando un objetivo oculta su backend tras Cloudflare (AS13335) o Fastly/CloudFront, el origen suele exponer el mismo certificado SSL, favicon o título HTML en su IP de datacenter (Hetzner, OVH, AWS, DigitalOcean).

*   **Pivote por Favicon Hash (MurmurHash3):**
    ```shodan
    http.favicon.hash:<HASH> -org:"Cloudflare, Inc." -asn:AS13335
    ```
    *Cálculo rápido del hash en un solo comando:*
    ```bash
    # Vía Python + mmh3
    python3 -c "import urllib.request, codecs, mmh3; print(mmh3.hash(codecs.encode(urllib.request.urlopen('https://target.com/favicon.ico').read(), 'base64')))"

    # O vía httpx (extrae directamente el hash en terminal)
    echo "https://target.com" | httpx -favicon -silent
    ```

*   **Pivote por Certificado SSL (Subject CN / Alt Names):**
    Los certificados autoemitidos o emitidos directamente en el servidor origen a menudo filtran el dominio corporativo:
    ```shodan
    ssl.cert.subject.CN:"cliente.com" -org:"Cloudflare, Inc." -asn:AS13335
    ssl.cert.subject.alt_name:"*.cliente.com" -org:"Cloudflare, Inc."
    ```

*   **Pivote por Título HTML exacto:**
    Si el título de la aplicación web es corporativo o poco común:
    ```shodan
    http.title:"Panel de Control - Portal Cliente" -org:"Cloudflare, Inc."
    ```

*   **Pivote por Fragmentos en Body HTML (Tokens/Analytics/Metadatos):**
    ```shodan
    http.html:"UA-XXXXX-Y" -asn:AS13335
    http.html:"G-XXXXXXXXXX" -org:"Cloudflare, Inc."
    ```

*   **Pivote por Fingerprint JARM:**
    Identifica servidores con la misma pila TLS configurada en el origen:
    ```shodan
    ssl.jarm:<JARM_HASH> org:"Hetzner Online GmbH"
    ```

---

### 1.2 Bases de Datos Expuestas (Sin Autenticación o Accesibles)
Detecta bases de datos abiertas en los rangos del cliente (`net:` o `org:`):

*   **MongoDB:**
    ```shodan
    # Instancias de MongoDB que exponen métricas (generalmente sin auth)
    net:203.0.113.0/24 port:27017 "totalSize" -"authentication required"
    port:27017 "MongoDB Server Information" org:"Nombre Cliente"
    ```
*   **Redis:**
    ```shodan
    # Redis expuesto que responde con el banner de versión y sin pedir AUTH
    net:203.0.113.0/24 port:6379 "redis_version" -"Authentication required"
    ```
*   **Elasticsearch:**
    ```shodan
    # Cluster abierto que devuelve el JSON de bienvenida por defecto
    net:203.0.113.0/24 port:9200 "You Know, for Search" "cluster_name"
    ```
*   **PostgreSQL / MySQL:**
    ```shodan
    port:5432 "PostgreSQL" org:"Nombre Cliente"
    port:3306 "mysql_native_password" net:203.0.113.0/24
    ```
*   **Memcached & CouchDB:**
    ```shodan
    port:11211 "STAT version" net:203.0.113.0/24
    port:5984 "couchdb" "welcome" net:203.0.113.0/24
    ```

---

### 1.3 Paneles de Administración y Entornos Dev
*   **Spring Boot Actuator:**
    ```shodan
    http.favicon.hash:116323821 org:"Nombre Cliente"
    http.title:"Whitelabel Error Page" net:203.0.113.0/24
    ```
*   **Jenkins & Tomcat:**
    ```shodan
    http.title:"Dashboard [Jenkins]" org:"Nombre Cliente"
    http.title:"Tomcat Web Application Manager" net:203.0.113.0/24
    ```
*   **Kibana & Grafana:**
    ```shodan
    port:5601 "kibana" org:"Nombre Cliente"
    http.title:"Grafana" port:3000 net:203.0.113.0/24
    ```
*   **phpMyAdmin:**
    ```shodan
    http.title:"phpMyAdmin" org:"Nombre Cliente"
    ```
*   **Dispositivos Perimetrales / VPN:**
    ```shodan
    port:443 "webvpn" org:"Nombre Cliente"
    http.title:"GlobalProtect Portal" net:203.0.113.0/24
    port:10443 "FortiGate" org:"Nombre Cliente"
    ```

---

### 1.4 Puertos Olvidados y Superficie Crítica de Infraestructura
*   **Docker Daemon sin TLS (RCE Inmediato):**
    ```shodan
    port:2375 "DockerContainers" net:203.0.113.0/24
    ```
*   **Kubernetes / Kubelet / etcd:**
    ```shodan
    port:10250 "Unauthorized" net:203.0.113.0/24
    port:6443 "kubernetes" org:"Nombre Cliente"
    port:2379 "rafthttp" net:203.0.113.0/24
    ```
*   **Servicios Legados / Gestión Remota:**
    ```shodan
    net:203.0.113.0/24 port:3389,445,23,21,5900,873,2049
    ```

---

## 2. Comandos CLI Esenciales de Shodan

Regla de oro: **`count` antes de buscar (0 créditos), `download` para guardar, y `parse` en local (0 créditos).**

### 2.1 Validación Previa: `count` y `stats` (0 Créditos)
```bash
# Saber cuántos activos coinciden sin gastar créditos
shodan count org:"Nombre Cliente"

# Ver distribución por puertos y sistemas sin descargar nada
shodan stats --facets port:10,country:5 net:203.0.113.0/24
shodan stats --facets product:10 org:"Nombre Cliente"
```

### 2.2 Descarga y Análisis Offline: `shodan download` + `shodan parse`
- `download` descarga un archivo comprimido `.json.gz` (gasta 1 crédito por cada 100 resultados).
- `parse` lee el archivo en local las veces que quieras sin tocar la API ni gastar créditos.

```bash
# 1. Descargar resultados (limitar a 100)
shodan download cliente_assets "org:'Nombre Cliente'" --limit 100

# 2. Extraer IP y Puerto formateados
shodan parse --fields ip_str,port --separator ":" cliente_assets.json.gz > targets.txt

# 3. Extraer IPs únicas
shodan parse --fields ip_str cliente_assets.json.gz | sort -u > ips_unicas.txt

# 4. Extraer IP, puerto, producto y vulnerabilidades
shodan parse --fields ip_str,port,product,vulns --separator "," cliente_assets.json.gz
```

### 2.3 Inspección de Host: `shodan host`
Devuelve el perfil detallado de una IP (servicios abiertos, certificados, banners y CVEs asociados). **No consume Query Search Credits**:
```bash
shodan host 203.0.113.42
```

### 2.4 Escaneo Bajo Demanda: `shodan scan submit`
Fuerza a Shodan a enviar sondas a una IP y actualizar su base de datos. Consume **1 Scan Credit** por IP (tienes 100 al mes):
```bash
shodan scan submit 203.0.113.42
shodan scan list
```

---

## 3. Sistema de Alertas y Monitorización (`shodan alert`)

El plan Academic/Dev incluye **16 IPs de monitoreo continuo**. Permite vigilar la infraestructura de un cliente durante una auditoría para recibir avisos si abren un puerto o exponen una base de datos.

```bash
# 1. Crear alerta para un rango o IPs
shodan alert create "Cliente-Prod" 203.0.113.0/28

# 2. Listar alertas y anotar el ID
shodan alert list

# 3. Activar los triggers críticos
shodan alert enable <ALERT_ID> new_service,open_database,vulnerable,ssl_expired

# 4. Al terminar la auditoría, borrar para reciclar cupo
shodan alert remove <ALERT_ID>
```

---

## 4. El Filtro `vuln:` y la API Gratuita InternetDB

- **En la Web (shodan.io):** El filtro `vuln:` y `has_vuln:true` están activos. Puedes buscar:
  `org:"Nombre Cliente" vuln:CVE-2023-3519` o `net:203.0.113.0/24 has_vuln:true`
- **Por Consola / Scripts:** Shodan dispone de la API pública gratuita **InternetDB** (`https://internetdb.shodan.io/{ip}`) que devuelve directamente todos los CVEs y puertos sin gastar créditos de tu cuenta:

```bash
# One-liner para comprobar CVEs de una lista de IPs en segundos
cat ips.txt | while read ip; do 
  curl -s "https://internetdb.shodan.io/${ip}" | jq -r 'select(.vulns != null and (.vulns | length > 0)) | "\(.ip) -> \(.vulns | join(", "))"'; 
done
```

En PowerShell:
```powershell
Get-Content .\ips.txt | ForEach-Object {
    $r = Invoke-RestMethod -Uri "https://internetdb.shodan.io/$_" -ErrorAction SilentlyContinue
    if ($r.vulns.Count -gt 0) {
        [PSCustomObject]@{ IP = $r.ip; Ports = ($r.ports -join ","); CVEs = ($r.vulns -join ", ") }
    }
} | Format-Table -AutoSize
```
