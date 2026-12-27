"""Layers 2, 3 and 4.

Nothing in here may import from plant/ or read the truth feed. Faultline knows
the boiler only through the PLC's registers and its own copy of the numbers in
config/plant.yaml. A test enforces this.
"""
