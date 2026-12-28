import { readFileSync } from 'node:fs';
import { z } from 'zod';

const bool = z.enum(['true', 'false']).transform((v) => v === 'true');

const schema = z
  .object({
    NODE_ENV: z.enum(['development', 'test', 'production']).default('development'),
    PORT: z.coerce.number().int().min(0).max(65535).default(3000),
    APP_ORIGIN: z.url().default('http://localhost:5173').transform((v) => new URL(v).origin),
    DB_HOST: z.string().default('127.0.0.1'),
    DB_PORT: z.coerce.number().int().default(3306),
    DB_NAME: z.string().regex(/^\w+$/).default('gestor_vulnerabilidades'),
    DB_USER: z.string().min(1),
    DB_PASSWORD: z.string().min(1),
    // TLS hacia MySQL. Desactivarlo solo es razonable si la base está en la misma máquina o red privada.
    DB_TLS: bool.optional(),
    DB_TLS_CA_FILE: z.string().optional(),
    AUDIT_HMAC_KEY: z
      .string()
      .regex(/^[0-9a-f]{64,}$/i, 'debe tener al menos 32 bytes en hexadecimal (openssl rand -hex 32)')
      .transform((v) => Buffer.from(v, 'hex')),
    COOKIE_SECURE: bool.optional(),
    // Cantidad de proxies de confianza delante de la app; con 0 se ignora X-Forwarded-For.
    TRUST_PROXY: z.coerce.number().int().min(0).default(0),
    LOGIN_RATE_LIMIT: z.coerce.number().int().positive().default(20),
    API_RATE_LIMIT: z.coerce.number().int().positive().default(300),
    LOG_LEVEL: z.enum(['silent', 'error', 'warn', 'info', 'debug']).default('info'),
  })
  .transform((env) => ({
    env: env.NODE_ENV,
    port: env.PORT,
    origin: env.APP_ORIGIN,
    db: {
      host: env.DB_HOST,
      port: env.DB_PORT,
      database: env.DB_NAME,
      user: env.DB_USER,
      password: env.DB_PASSWORD,
      ...tlsOptions(env),
    },
    auditKey: env.AUDIT_HMAC_KEY,
    cookieSecure: env.COOKIE_SECURE ?? env.NODE_ENV === 'production',
    trustProxy: env.TRUST_PROXY,
    loginRateLimit: env.LOGIN_RATE_LIMIT,
    apiRateLimit: env.API_RATE_LIMIT,
    logLevel: env.LOG_LEVEL,
  }));

function tlsOptions({ DB_TLS: enabled, DB_TLS_CA_FILE: caFile, NODE_ENV: mode }) {
  // Sin TLS, MySQL 8 exige pedirle su clave pública para cifrar la contraseña.
  if (!(enabled ?? mode === 'production')) return { allowPublicKeyRetrieval: true };
  return {
    ssl: {
      minVersion: 'TLSv1.2',
      verifyIdentity: true,
      ...(caFile && { ca: readFileSync(caFile, 'utf8') }),
    },
  };
}

/** Valida el entorno al arrancar: es preferible no iniciar que iniciar mal configurado. */
export function loadConfig(env = process.env) {
  const result = schema.safeParse(env);
  if (!result.success) {
    const problems = result.error.issues.map((i) => `  ${i.path.join('.')}: ${i.message}`);
    throw new Error(`Configuración no válida:\n${problems.join('\n')}`);
  }
  return result.data;
}
