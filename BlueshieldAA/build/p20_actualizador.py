# 4.3: el historial de actualizaciones distingue cuando se ha abierto el programa para que
# se actualice con su propio actualizador (plan B cuando winget no puede).
rep("e.result === 'OK' ? 'actualizado'", "e.result === 'Abierto' ? 'abierto para que se actualice solo' : e.result === 'OK' ? 'actualizado'")
