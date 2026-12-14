/** Complete estas tres funciones. Las otras cuatro tareas están en contracts/. */
import { timingSafeEqual } from 'node:crypto';

export function analizarRiesgos(escenario) {
  const { modelo, poder, validadores, pares, confirmaciones, confirmacionesRequeridas } = escenario;
  const codigos = [];

  if (modelo === 'PoW') {
    const pesoPorOperador = new Map();
    let total = 0;
    for (const { operador, peso } of poder) {
      total += peso;
      pesoPorOperador.set(operador, (pesoPorOperador.get(operador) ?? 0) + peso);
    }
    if (total > 0) {
      const maximo = Math.max(...pesoPorOperador.values());
      if (maximo * 2 > total) codigos.push('POW_MAYORITARIO');
    }
  }

  if (validadores.length > 1 && validadores.every(v => v.operador === validadores[0].operador)) {
    codigos.push('IDENTIDADES_CONCENTRADAS');
  }

  const proveedores = new Set(pares.map(p => p.proveedor));
  if (proveedores.size < 2) codigos.push('PARES_SIN_DIVERSIDAD');

  if (confirmaciones < confirmacionesRequeridas) codigos.push('CONFIRMACION_INSUFICIENTE');

  return codigos.sort();
}

export function autorizarRPC(solicitud, politica) {
  const esperado = Buffer.from(`Bearer ${politica.token}`, 'utf8');
  const recibido = Buffer.from(String(solicitud.autorizacion ?? ''), 'utf8');
  const credencialValida = esperado.length === recibido.length && timingSafeEqual(esperado, recibido);
  if (!credencialValida) return { permitido: false, codigo: 401 };
  if (solicitud.origen !== politica.origen) return { permitido: false, codigo: 403 };
  if (!politica.metodos.includes(solicitud.metodo)) return { permitido: false, codigo: 403 };
  return { permitido: true, codigo: 200 };
}

export function validarDependencia(mensaje, politica) {
  if (mensaje.redOrigen !== politica.redOrigen || mensaje.pruebaValida !== true) return false;
  if (!Number.isSafeInteger(mensaje.nonce) || mensaje.nonce <= politica.ultimoNonce) return false;
  if (!Number.isSafeInteger(mensaje.edadSegundos) || mensaje.edadSegundos < 0
    || mensaje.edadSegundos > politica.maxEdadSegundos) return false;
  if (!Array.isArray(mensaje.fuentes)) return false;
  const distintas = new Set(mensaje.fuentes);
  if (distintas.size < 2) return false;
  if (![...distintas].every(f => politica.fuentesPermitidas.includes(f))) return false;
  return true;
}
