# Modelo de amenazas

Qué ataques se consideraron, qué los detiene y qué queda fuera. Cada defensa marcada con † tiene una prueba en `internal/server/server_test.go`.

| Ataque | Defensa |
|---|---|
| Phishing con un dominio parecido | El navegador firma el origen real y el servidor lo compara † |
| Repetir una respuesta capturada | El challenge se borra al leerlo, aunque la verificación falle, y vence a los 2 min † |
| Usar la respuesta de una ceremonia en otra | Cada challenge guarda su tipo y, si aplica, la sesión que lo pidió † |
| CSRF | Cookies `SameSite=Strict` y comprobación de `Origin` en todo lo que modifica † |
| Abusar de una sesión abierta | Agregar o quitar passkeys y cambiar códigos exige verificar una passkey; cada verificación sirve para una sola acción † |
| Copia de la base de datos | Solo contiene llaves públicas y hashes de tokens y códigos |
| Adivinar códigos de recuperación | 80 bits de azar y 5 intentos por IP, uno más por minuto † |
| Gastar un código dos veces a la vez | El borrado del código y el alta de la passkey van en la misma transacción † |
| Averiguar quién tiene cuenta | El login no pide usuario; la recuperación responde igual exista o no † |
| Passkey clonada | Se rechaza si el contador de firmas no avanza, y queda en la actividad † |
| XSS | CSP sin código en línea; la interfaz solo escribe con `textContent` |

## Decisiones

**SHA-256 para tokens y códigos.** Un hash lento protege secretos que una persona elige. Estos tienen 80 bits o más de azar: probarlos todos no es viable ni con un hash rápido.

**El código se gasta al terminar, no al empezar.** Si se gastara antes, cancelar el diálogo del navegador lo quemaría.

**Una sola conexión a SQLite.** Las transacciones hacen fila. Para un servicio de autenticación pequeño es más simple que manejar `SQLITE_BUSY`; con varias instancias haría falta otra base.

## Lo que no cubre

- **Registro.** Al terminar de crear una cuenta se sabe si el nombre está ocupado. Es inevitable con nombres únicos.
- **Dispositivo comprometido.** Un programa malicioso con control del navegador puede actuar dentro de la sesión.
- **Marca del autenticador.** No se pide attestation, así que no se sabe si la llave está en hardware.
- **Passkeys sincronizadas.** Suelen enviar el contador en 0: para ellas no hay detección de clones.
- **Límites por IP en memoria.** Se pierden al reiniciar y no se comparten entre instancias.
