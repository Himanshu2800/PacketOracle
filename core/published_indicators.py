"""Curated, versioned indicators available offline in the native analyzer."""
CORUNA_SOURCE = (
    'https://github.com/PaloAltoNetworks/Unit42-timely-threat-intel/blob/main/'
    '2026-10-16-Coruna-like-and-DarkSword-exploit-kit-activity.txt'
)
FEED_VERSION = '2026-12-06.1'
CORUNA_DOMAINS = (
    '8itk5k-3n302ot5eo.store',
    'aiask0912.com',
    'auukk.com',
    'abn3l8febkskxmce0tat6ide.store',
    'cashbus.org',
    'c2uge9o8jb9b8dk1ty84q56.org',
    'f3dlvbk5edo5s57.icu',
    'jskdljk.top',
    'static.flyfun.cc',
)
PUBLISHED_INDICATORS = tuple(
    dict(type='domain', indicator=domain, source=CORUNA_SOURCE,
         label='Unit 42: Coruna-like or DarkSword infrastructure')
    for domain in CORUNA_DOMAINS
)
