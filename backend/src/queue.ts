import { Queue, Worker, Job } from 'bullmq';
import IORedis from 'ioredis';
import { executePlaybookGraph } from './engine';
import { store } from './store';
import { IncidentPayload, PlaybookExecution } from './types';

const REDIS_HOST = process.env.REDIS_HOST || '127.0.0.1';
const REDIS_PORT = Number(process.env.REDIS_PORT || 6379);

export const redisConnection = new IORedis({
  host: REDIS_HOST,
  port: REDIS_PORT,
  maxRetriesPerRequest: null,
});

export const SOAR_QUEUE_NAME = 'soar-playbook-executions';

export interface PlaybookJobData {
  executionId: string;
  playbookId: string;
  incident: IncidentPayload;
}

export const playbookQueue = new Queue<PlaybookJobData>(SOAR_QUEUE_NAME, {
  connection: redisConnection,
});

export function startPlaybookWorker(): Worker<PlaybookJobData> {
  const worker = new Worker<PlaybookJobData>(
    SOAR_QUEUE_NAME,
    async (job: Job<PlaybookJobData>) => {
      const { executionId, playbookId, incident } = job.data;
      const playbook = store.getPlaybook(playbookId);

      if (!playbook) {
        store.updateExecution(executionId, {
          status: 'FAILED',
          finishedAt: new Date().toISOString(),
        });
        throw new Error(`Playbook ${playbookId} no encontrado`);
      }

      store.updateExecution(executionId, { status: 'RUNNING' });

      try {
        const steps = await executePlaybookGraph(executionId, playbook, incident);
        store.updateExecution(executionId, {
          status: 'COMPLETED',
          steps,
          finishedAt: new Date().toISOString(),
        });
      } catch (err) {
        store.updateExecution(executionId, {
          status: 'FAILED',
          finishedAt: new Date().toISOString(),
        });
        throw err;
      }
    },
    {
      connection: redisConnection,
      concurrency: 5,
    }
  );

  worker.on('completed', (job) => {
    console.log(`[BullMQ Worker] Ejecución completada: ${job.data.executionId}`);
  });

  worker.on('failed', (job, err) => {
    console.error(`[BullMQ Worker] Ejecución fallida (${job?.data.executionId}):`, err.message);
  });

  return worker;
}

export async function enqueuePlaybookExecution(
  playbookId: string,
  incident: IncidentPayload
): Promise<PlaybookExecution> {
  const playbook = store.getPlaybook(playbookId);
  if (!playbook) {
    throw new Error('Playbook no encontrado');
  }

  const executionId = `EXEC-${Math.random().toString(36).substring(2, 8).toUpperCase()}`;
  const executionRecord: PlaybookExecution = {
    executionId,
    playbookId: playbook.id,
    playbookName: playbook.name,
    status: 'QUEUED',
    incident,
    startedAt: new Date().toISOString(),
    steps: [],
  };

  store.addExecution(executionRecord);

  await playbookQueue.add('run-playbook', {
    executionId,
    playbookId: playbook.id,
    incident,
  });

  return executionRecord;
}
