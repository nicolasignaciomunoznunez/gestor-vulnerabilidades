# Gestor de vulnerabilidades

[![CI](https://github.com/nicolasignaciomunoznunez/gestor-vulnerabilidades/actions/workflows/ci.yml/badge.svg)](https://github.com/nicolasignaciomunoznunez/gestor-vulnerabilidades/actions/workflows/ci.yml)

Aplicación para registrar vulnerabilidades, asignarlas, corregirlas dentro de un plazo y demostrar después quién hizo qué. Node.js con Express, React y MySQL.

![Resumen con plazos vencidos, severidades y tendencia semanal](docs/resumen.png)

## Qué hace

- **Hallazgos con CVSS 3.1.** El servidor calcula el puntaje a partir del vector. La calculadora es propia y se prueba con vulnerabilidades conocidas y con los 2.592 vectores posibles.
- **Plazos según severidad.** Cada hallazgo recibe una fecha límite. Aceptar un riesgo exige justificación y vencimiento.
- **Flujo con doble control.** Quien marca una corrección no puede verificarla.
- **Cuatro roles.** Administración, análisis, desarrollo (solo ve lo que tiene asignado) y auditoría (solo lectura).
- **Auditoría verificable.** Los movimientos van encadenados con HMAC, y un botón comprueba que nadie los haya alterado.
- **Importación de `npm audit`** sin duplicados, y exportación a CSV.

| Listado | Detalle |
| --- | --- |
| ![Listado de hallazgos](docs/hallazgos.png) | ![Detalle de un hallazgo](docs/detalle.png) |

## Probarlo

Con Docker:

```bash
cp .env.example .env
# Completa DB_PASSWORD, DB_ADMIN_PASSWORD y AUDIT_HMAC_KEY (openssl rand -hex 32 sirve para las tres)
docker compose up -d --build
docker compose exec app node api/scripts/seed.js
```

El último comando carga datos ficticios y muestra las cuentas de demostración con su contraseña. La aplicación queda en <http://localhost:3000>.

Para desarrollar, con Node.js 22 y MySQL 8 en tu equipo:

```bash
npm ci
npm run db:migrate   # crea la base, las tablas y la cuenta de la aplicación
npm run db:seed      # opcional: datos ficticios
npm run dev:api      # en una terminal
npm run dev:web      # en otra: http://localhost:5173
```

Para empezar sin datos ficticios, crea la primera cuenta con `npm run user:admin -- correo@empresa.cl "Nombre Apellido"`.

## Decisiones de seguridad

| Riesgo | Qué se hace | Dónde |
| --- | --- | --- |
| Acceso a datos ajenos (IDOR) | Toda consulta de hallazgos incluye el filtro de visibilidad del usuario. Un hallazgo ajeno responde 404. | [`findings.js`](api/src/modules/findings.js) |
| Robo de sesión | Token opaco en cookie `HttpOnly`, `Secure` y `SameSite=Strict`. En la base queda solo su SHA-256. Se revoca al instante. | [`sessions.js`](api/src/lib/sessions.js) |
| Fuerza bruta y enumeración de cuentas | Argon2id, bloqueo temporal, límite por IP, y la misma respuesta y verificación exista o no la cuenta. | [`auth.js`](api/src/modules/auth.js) |
| CSRF | `SameSite=Strict` y comprobación de `Origin` en cada escritura. | [`security.js`](api/src/middleware/security.js) |
| XSS | React escapa el contenido y la CSP no permite scripts en línea. | [`security.js`](api/src/middleware/security.js) |
| Inyección SQL | Sentencias preparadas; el orden y las columnas salen de listas fijas. | [`db.js`](api/src/db.js) |
| Fórmulas maliciosas en CSV | Se neutralizan los valores que una planilla ejecutaría. | [`csv.js`](api/src/lib/csv.js) |
| Alteración de la auditoría | Cadena HMAC con la clave fuera de la base. | [`audit.js`](api/src/lib/audit.js) |
| Compromiso de la API | Su cuenta de MySQL no puede cambiar tablas, ni editar o borrar la auditoría. | [`migrate.js`](api/src/migrate.js) |
| Cambios simultáneos | Control de versión: la segunda persona recibe un aviso y no pisa a la primera. | [`findings.js`](api/src/modules/findings.js) |

### Límites conocidos

- La cadena detecta alteraciones de quien accede a la base, no de quien además tenga `AUDIT_HMAC_KEY`. Restaurar un respaldo antiguo completo tampoco se detecta: para eso habría que guardar copias de la cabecera fuera del sistema.
- El límite de intentos se cuenta en la memoria del proceso. Con varias instancias hay que llevarlo a un almacén compartido, como Redis.
- No incluye segundo factor de autenticación.

## Pruebas

```bash
npm test             # calculadora y API
npm run build && npm run test:e2e   # recorrido completo en Chrome
npm run lint
```

Las pruebas de la API usan MySQL real y la misma cuenta de permisos mínimos que la aplicación. Cada archivo crea su propia base y la borra al terminar. La conexión administradora se indica con `TEST_DB_HOST`, `TEST_DB_PORT`, `TEST_DB_ADMIN_USER` y `TEST_DB_ADMIN_PASSWORD`.

## Estructura

```
api/            API en Express: módulos, middleware, migraciones y pruebas
web/            Interfaz en React con Vite
packages/cvss/  Calculadora CVSS 3.1, compartida por la API y la web
```
