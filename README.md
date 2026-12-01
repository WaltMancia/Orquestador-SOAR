# ⚡ SentinelSOAR — Visual Security Orchestration & Playbook Automation

**SentinelSOAR** es un motor de orquestación, automatización y respuesta ante incidentes de seguridad (**SOAR**) diseñado para complementar plataformas de monitoreo como *SOC Lite*.

Permite diseñar flujos visuales de respuesta mediante nodos (**React Flow**), procesar alertas de forma asíncrona sobre colas distribuidas (**BullMQ + Redis**), enriquecer indicadores de compromiso (IOCs) contra APIs de inteligencia de amenazas (**VirusTotal / AbuseIPDB**), aplicar bifurcaciones condicionales (`IF / ELSE`) y ejecutar acciones automatizadas de contención en firewall y notificación (**Slack / Discord**).

---

## ✨ Características Principales

* **Editor Visual de Playbooks (React Flow):** Interfaz interactiva de grafos dirigidos con soporte para nodos de tipo *Trigger*, *Threat Intel Enrichment*, *Condición Lógica (ramas TRUE/FALSE)*, *Contención en Firewall* y *Notificación*.
* **Procesamiento Asíncrono con BullMQ & Redis:** Desacopla la recepción de incidentes de su ejecución mediante trabajadores concurrentes con trazabilidad completa paso a paso.
* **Integración Híbrida (Live APIs + Sandbox Determinista):** Soporta claves reales de **VirusTotal v3**, **AbuseIPDB**, **Slack Webhooks** y **Discord Webhooks** vía variables de entorno, e incluye un modo de simulación determinista listo para pruebas sin configuración externa.
* **Firewall Perimetral Simulado:** Permite auditar y revertir bloqueos de IPs ejecutados automáticamente por los playbooks.

---

## 🏗️ Stack Tecnológico

* **Frontend:** React 18, TypeScript, `@xyflow/react` (React Flow v12), Tailwind CSS, Vite.
* **Backend & Workers:** Node.js 20, TypeScript, Express, BullMQ, IORedis.
* **Infraestructura:** Redis 7, Docker, Docker Compose, Nginx y GitHub Actions.

---

## 🚀 Despliegue Rápido con Docker Compose

```bash
docker compose up --build -d
```

* **Editor Visual & Dashboard SOAR:** `http://localhost:5174`
* **API & Estado de Colas BullMQ:** `http://localhost:4000/api/health`

*(Opcional)* Para habilitar consultas reales a APIs externas, crea un archivo `.env` en la raíz antes de levantar Docker:

```env
VIRUSTOTAL_API_KEY=tu_api_key
ABUSEIPDB_API_KEY=tu_api_key
SLACK_WEBHOOK_URL=https://hooks.slack.com/services/...
DISCORD_WEBHOOK_URL=https://discord.com/api/webhooks/...
```
