# Gestor de vulnerabilidades

[![CI](https://github.com/nicolasignaciomunoznunez/gestor-vulnerabilidades/actions/workflows/ci.yml/badge.svg)](https://github.com/nicolasignaciomunoznunez/gestor-vulnerabilidades/actions/workflows/ci.yml)

Aplicación para registrar vulnerabilidades, asignarlas, corregirlas dentro de un plazo y demostrar después quién hizo qué. Node.js con Express, React y MySQL.

![Resumen con plazos vencidos, severidades y tendencia semanal](docs/resumen.png)

## Qué hace

- **Hallazgos con CVSS 3.1.** El servidor calcula el puntaje a partir del vector. La calculadora es propia y se prueba con vulnerabilidades conocidas y con los 2.592 vectores posibles.
- **Plazos según severidad.** Cada hallazgo recibe una fecha límite. Aceptar un riesgo exige justificación y vencimiento.
- **Flujo con doble control.** Cerrar un hallazgo, descartarlo como falso positivo o bajar su puntaje necesita dos personas.
- **Cuatro roles.** Administración, análisis, desarrollo (solo ve lo que tiene asignado) y auditoría (solo lectura).
- **Auditoría verificable.** Los movimientos van encadenados con HMAC, y un botón detecta si se editaron, borraron o agregaron registros. Contra quien administra MySQL hace falta además la [comprobación externa](#comprobación-externa-de-la-auditoría).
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
| Fuerza bruta y enumeración de cuentas | Argon2id y cinco intentos por cuenta y dirección, descontados antes de verificar para que no sirva enviarlos a la vez. La respuesta es la misma exista o no la cuenta. | [`login-attempts.js`](api/src/lib/login-attempts.js) |
| Bloqueo de cuentas ajenas | Los fallos de un tercero no afectan al dueño, que entra desde otra dirección. | [`login-attempts.js`](api/src/lib/login-attempts.js) |
| Ingreso simultáneo a un cambio de contraseña | La sesión se abre solo si la contraseña verificada sigue vigente. | [`auth.js`](api/src/modules/auth.js) |
| Una persona que oculta un hallazgo | Doble control para cerrar, descartar y bajar el puntaje. El plazo sigue corriendo mientras se revisa un descarte. | [`workflow.js`](api/src/lib/workflow.js) |
| CSRF | `SameSite=Strict` y comprobación de `Origin` en cada escritura. | [`security.js`](api/src/middleware/security.js) |
| XSS | React escapa el contenido y la CSP no permite scripts en línea. | [`security.js`](api/src/middleware/security.js) |
| Inyección SQL | Sentencias preparadas; el orden y las columnas salen de listas fijas. | [`db.js`](api/src/db.js) |
| Fórmulas maliciosas en CSV | Se neutraliza toda celda que empezaría una fórmula, también si la planilla separa por punto y coma. | [`csv.js`](api/src/lib/csv.js) |
| Alteración de la auditoría | Cadena HMAC con la clave fuera de la base, cabecera que solo avanza y marcas externas. | [`audit.js`](api/src/lib/audit.js) |
| Compromiso de la API | Su cuenta de MySQL no puede cambiar tablas, ni editar o borrar la auditoría. Un registro que agregue sin la clave se detecta. | [`migrate.js`](api/src/migrate.js) |
| Cambios simultáneos | Control de versión: la segunda persona recibe un aviso y no pisa a la primera. | [`findings.js`](api/src/modules/findings.js) |

### Comprobación externa de la auditoría

Quien administra MySQL podría borrar los últimos registros y reponer una cabecera anterior, que es auténtica. La base sola no puede revelarlo. Este comando guarda una marca firmada en un archivo y compara la base con todas las marcas anteriores:

```bash
npm run audit:check -- /ruta/fuera-de-mysql/marcas.jsonl
```

Termina con error si algo no calza. Conviene ejecutarlo a diario y guardar el archivo en otro equipo.

### Límites conocidos

- La comprobación externa no ve lo que se escribió y se borró entre dos marcas, ni protege de quien además tenga `AUDIT_HMAC_KEY`.
- Quien obtenga la cuenta de MySQL de la API puede agregar registros sin firma. Se detectan, pero mientras sigan ahí las operaciones auditadas fallan.
- Una cuenta recibe hasta 50 intentos fallidos por hora sumando todas las direcciones. Un ataque repartido puede agotarlos y dejar fuera a quien entra desde una dirección nueva. Las direcciones con un ingreso correcto en los últimos 30 días no se ven afectadas.
- Quien comparte la dirección del dueño, por ejemplo en la misma oficina, sí puede agotar sus cinco intentos por 15 minutos.
- Administración puede aceptar un riesgo por sí sola, siempre con vencimiento, y crear cuentas. Todo queda en la auditoría.
- El límite general por IP se cuenta en la memoria del proceso. Con varias instancias hay que llevarlo a un almacén compartido, como Redis.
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
