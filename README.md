# POS License Manager

Panel privado en PHP para administrar el servicio de licencias de POS System Pro conectado a Supabase. Permite generar claves anuales compatibles con `pos_activate_annual_license`, ver las instalaciones registradas y suspender/reactivar instalaciones.

## Requisitos

- PHP 7.4 o posterior con `curl` y soporte de sesiones.
- Un proyecto Supabase con el esquema `public.pos_installations` y `public.pos_license_keys` creado mediante [`supabase/licensing.sql`](https://github.com/freedarwuin/POS-System-Pro/blob/feature/licencias-supabase/supabase/licensing.sql).
- Sitio servido exclusivamente por HTTPS en producción.

## Configuración

Configura estas variables en el entorno del proceso PHP/Apache/FPM. No guardes los valores en este repositorio ni en archivos públicos:

```text
SUPABASE_URL=https://tu-proyecto.supabase.co
SUPABASE_SERVICE_ROLE_KEY=tu_clave_de_servicio_privada
ADMIN_PASSWORD=una_contraseña_larga_y_aleatoria
```

La clave `service_role` se necesita para las operaciones administrativas de lectura/escritura. Solo se usa en peticiones servidor-a-servidor, nunca se envía al navegador. No configures una clave publishable/anon como `SUPABASE_SERVICE_ROLE_KEY`. Mantén además habilitada la verificación TLS y restringe los permisos del servidor.

Después de configurar las variables, publica `index.php` en el directorio web. La contraseña administrativa no tiene un valor predeterminado; sin `ADMIN_PASSWORD`, el acceso queda deshabilitado.

## Uso

1. Abre el sitio por HTTPS e inicia sesión con `ADMIN_PASSWORD`.
2. **Generar licencia** crea una clave aleatoria de 256 bits y envía a Supabase únicamente su hash SHA-256 (normalizado en mayúsculas, igual que el cliente del POS).
3. Copia la clave mostrada y entrégala al cliente mediante un canal privado. La clave original no se almacena y solo se muestra en esa respuesta.
4. El cliente la activa en el POS con su UUID de instalación. La tabla refleja estado, tipo y vencimiento.
5. Usa **Suspender** o **Reactivar** para actualizar el estado remoto. La próxima validación en línea del POS recibirá el cambio.

Las fechas se muestran en UTC. El listado está limitado a las 500 instalaciones más recientes.

## Seguridad

- Protege la URL con HTTPS; la cookie de sesión se marca `Secure` automáticamente cuando la petición usa HTTPS.
- Usa una contraseña administrativa única y larga; permite acceso al panel solo a personal autorizado y, si es posible, limita el acceso por VPN o IP.
- La sesión usa cookies `HttpOnly` y `SameSite=Strict`, regeneración de identificador al entrar y token CSRF en las operaciones POST.
- El panel no proporciona una opción de revelar o recuperar claves previamente emitidas ni registra su contenido.
- No expongas `SUPABASE_SERVICE_ROLE_KEY` en JavaScript, HTML, logs, repositorios ni variables públicas del hosting.

## Compatibilidad con el POS

El esquema y las RPC deben corresponder a la integración de licencias de la rama [`feature/licencias-supabase`](https://github.com/freedarwuin/POS-System-Pro/tree/feature/licencias-supabase). La generación guarda registros en `pos_license_keys`; la activación del cliente existente consume la clave y la vincula al UUID en `pos_installations`.
