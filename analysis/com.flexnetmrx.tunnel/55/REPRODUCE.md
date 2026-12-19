# Reproducir

```bash
python decoders/Python/flexnet_b42.py base.apk --builtin-catalog
python -m unittest tests.test_flexnet_b55 tests.test_flexnet_b46
```

El catalogo vivo requiere la app en un dispositivo real (atestacion); no se fabrica enrollment ni concesion.
