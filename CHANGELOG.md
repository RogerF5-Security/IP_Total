# Historial de versiones

## [Sin publicar] - 2026-11-30

### Seguridad

- **IPtoOS, reporte HTML (Baja):**
  - Las celdas se concatenaban sin escapar. El nombre de DNS inverso (PTR) lo controla el dueño de la IP auditada; los banners ya se filtraban.
  - Ahora `build_html_report()` aplica `html.escape(quote=True)` a todas las celdas y declara `Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'`.
  - Que un PTR con `<` llegue a Python depende del resolver; la corrección cierra el caso con independencia de él.
- `ip_total_core.py` (IP Total principal) no cambia: ya validaba el objetivo, ejecutaba los comandos en forma de lista y escapaba el HTML.
- **Pruebas:** `tests/test_security_hardening.py` (2 casos).
