"""Source acquisition helpers (Phase 04): safe ZIP extractor, local-directory copy, hardened clone.

``extract.py`` and ``localcopy.py`` are standalone standard-library scripts the worker runs as
confined processes (``python -I``); :mod:`engine.sources.git` builds the confined clone.
"""
