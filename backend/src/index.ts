import cors from 'cors';
import dotenv from 'dotenv';
import express from 'express';
import { v4 as uuidv4 } from 'uuid';
import {
  enqueuePlaybookExecution,
  playbookQueue,
  startPlaybookWorker,
} from './queue';
import { store } from './store';
import { IncidentPayload, Playbook } from './types';

dotenv.config();

const app = express();
app.use(cors());
app.use(express.json());

const PORT = Number(process.env.PORT || 4000);

// Iniciar el worker de BullMQ
startPlaybookWorker();

app.get('/api/health', async (_req, res) => {
  try {
    const counts = await playbookQueue.getJobCounts();
    res.json({
      status: 'ok',
      service: 'SentinelSOAR API + BullMQ Worker',
      queueMetrics: counts,
    });
  } catch (err: any) {
    res.status(500).json({ status: 'degraded', error: err.message });
  }
});

// Obtener todos los playbooks
app.get('/api/playbooks', (_req, res) => {
  res.json(store.getAllPlaybooks());
});

// Crear o actualizar un playbook visual (React Flow)
app.post('/api/playbooks', (req, res) => {
  const body = req.body as Partial<Playbook>;
  if (!body.name || !Array.isArray(body.nodes) || !Array.isArray(body.edges)) {
    res.status(400).json({ error: 'Formato de playbook inválido (requiere name, nodes y edges).' });
    return;
  }

  const playbook: Playbook = {
    id: body.id || `pb-${uuidv4().slice(0, 8)}`,
    name: body.name,
    description: body.description || 'Playbook personalizado de respuesta automatizada.',
    triggerType: body.triggerType || 'INCIDENT_WEBHOOK',
    active: body.active ?? true,
    nodes: body.nodes,
    edges: body.edges,
    updatedAt: new Date().toISOString(),
  };

  const saved = store.savePlaybook(playbook);
  res.status(201).json(saved);
});

// Disparar ejecución asíncrona de un playbook mediante BullMQ
app.post('/api/playbooks/:id/trigger', async (req, res) => {
  const { id } = req.params;
  const incident = req.body as IncidentPayload;

  if (!incident || !incident.sourceIp) {
    res.status(400).json({ error: 'Se requiere al menos sourceIp en el payload del incidente.' });
    return;
  }

  const normalizedIncident: IncidentPayload = {
    title: incident.title || 'Suspicious Network Activity Detected',
    sourceIp: incident.sourceIp.trim(),
    severity: incident.severity || 'HIGH',
    indicatorType: incident.indicatorType || 'ip',
    rawLog: incident.rawLog,
  };

  try {
    const execution = await enqueuePlaybookExecution(id, normalizedIncident);
    res.status(202).json(execution);
  } catch (err: any) {
    res.status(404).json({ error: err.message });
  }
});

// Listar ejecuciones recientes y sus trazas paso a paso
app.get('/api/executions', (_req, res) => {
  res.json(store.getExecutions());
});

app.get('/api/executions/:executionId', (req, res) => {
  const exec = store.getExecutionById(req.params.executionId);
  if (!exec) {
    res.status(404).json({ error: 'Ejecución no encontrada' });
    return;
  }
  res.json(exec);
});

// Gestión del Firewall Simulado (IPs bloqueadas por el SOAR)
app.get('/api/firewall/blocked', (_req, res) => {
  res.json(store.getBlockedIps());
});

app.delete('/api/firewall/blocked/:ip', (req, res) => {
  const removed = store.unblockIp(req.params.ip);
  if (!removed) {
    res.status(404).json({ error: 'La IP no está en la lista de bloqueo.' });
    return;
  }
  res.json({ unblocked: true, ip: req.params.ip });
});

app.listen(PORT, '0.0.0.0', () => {
  console.log(`SentinelSOAR API escuchando en http://0.0.0.0:${PORT}`);
});
