# Bitácora

App web para acompañar a los asesorados durante el programa de 12 semanas.

- `index.html`: toda la app (cliente y coach). Se publica como sitio estático.
- `supabase/schema.sql`: tablas y reglas de seguridad (proyecto `mindset-auditoria`).
- `supabase/functions/crear-cliente`: función para que el coach dé de alta clientes.

La sesión queda guardada en cada dispositivo: el cliente pone email y contraseña solo la primera vez.
