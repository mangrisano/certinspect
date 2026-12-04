window.BENCHMARK_DATA = {
  "lastUpdate": 1796397893425,
  "repoUrl": "https://github.com/mangrisano/certinspect",
  "entries": {
    "certinspect benchmarks": [
      {
        "commit": {
          "author": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "committer": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "distinct": true,
          "id": "e3fd33f88fb52c00a41657d922764ed80f6d3c55",
          "message": "ci: add performance benchmark workflow and badge",
          "timestamp": "2026-07-31T23:21:36+02:00",
          "tree_id": "f5e6d84ad1aff0f892a3404b93e88041346c1ce4",
          "url": "https://github.com/mangrisano/certinspect/commit/e3fd33f88fb52c00a41657d922764ed80f6d3c55"
        },
        "date": 1785532920500,
        "tool": "pytest",
        "benches": [
          {
            "name": "benchmarks/bench_perf.py::test_load_certificate",
            "value": 103394.06189007917,
            "unit": "iter/sec",
            "range": "stddev: 9.712916520923303e-7",
            "extra": "mean: 9.67173531748008 usec\nrounds: 8837"
          },
          {
            "name": "benchmarks/bench_perf.py::test_analyze",
            "value": 21543.732810648373,
            "unit": "iter/sec",
            "range": "stddev: 0.000012420795729614504",
            "extra": "mean: 46.41721138992831 usec\nrounds: 1036"
          },
          {
            "name": "benchmarks/bench_perf.py::test_format_json",
            "value": 97671.29134494564,
            "unit": "iter/sec",
            "range": "stddev: 0.0000028272990044933283",
            "extra": "mean: 10.238423043556379 usec\nrounds: 14989"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "committer": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "distinct": true,
          "id": "27f3ac627d7d52a0cae18a47c376e81661f95b56",
          "message": "docs: add a table of contents to the README",
          "timestamp": "2026-08-03T17:29:36+02:00",
          "tree_id": "5c6b6e67ffd6c8894442eb8fba309dedfa9eb7bf",
          "url": "https://github.com/mangrisano/certinspect/commit/27f3ac627d7d52a0cae18a47c376e81661f95b56"
        },
        "date": 1785771008620,
        "tool": "pytest",
        "benches": [
          {
            "name": "benchmarks/bench_perf.py::test_load_certificate",
            "value": 101630.69004861685,
            "unit": "iter/sec",
            "range": "stddev: 0.000001630481862602589",
            "extra": "mean: 9.839547478440146 usec\nrounds: 10331"
          },
          {
            "name": "benchmarks/bench_perf.py::test_analyze",
            "value": 17325.81615545752,
            "unit": "iter/sec",
            "range": "stddev: 0.000006450521451100237",
            "extra": "mean: 57.71733874049024 usec\nrounds: 1048"
          },
          {
            "name": "benchmarks/bench_perf.py::test_format_json",
            "value": 95213.38165085262,
            "unit": "iter/sec",
            "range": "stddev: 0.000001657597095052072",
            "extra": "mean: 10.502725380209675 usec\nrounds: 21568"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "committer": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "distinct": true,
          "id": "875fced61ac6070ff469894d711d8e0fbfe6acc9",
          "message": "chore(release): 1.13.0",
          "timestamp": "2026-08-03T19:19:34+02:00",
          "tree_id": "b2b82e15b46476b261ca9487b1062d2656c6d5ab",
          "url": "https://github.com/mangrisano/certinspect/commit/875fced61ac6070ff469894d711d8e0fbfe6acc9"
        },
        "date": 1785777608626,
        "tool": "pytest",
        "benches": [
          {
            "name": "benchmarks/bench_perf.py::test_load_certificate",
            "value": 105131.9339112863,
            "unit": "iter/sec",
            "range": "stddev: 0.00000136267763356932",
            "extra": "mean: 9.511857746703607 usec\nrounds: 10172"
          },
          {
            "name": "benchmarks/bench_perf.py::test_analyze",
            "value": 17522.648022534857,
            "unit": "iter/sec",
            "range": "stddev: 0.000007186231057379357",
            "extra": "mean: 57.06900000011175 usec\nrounds: 1057"
          },
          {
            "name": "benchmarks/bench_perf.py::test_format_json",
            "value": 97293.55760107706,
            "unit": "iter/sec",
            "range": "stddev: 0.000001647655519409758",
            "extra": "mean: 10.27817282723075 usec\nrounds: 22103"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "committer": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "distinct": true,
          "id": "a7c2265d1072648c9ccc71e2b679f41e00d3904c",
          "message": "chore(release)!: 2.0.0",
          "timestamp": "2026-08-03T20:02:21+02:00",
          "tree_id": "76212e127a8b140ade4c03a118924db7df9fe023",
          "url": "https://github.com/mangrisano/certinspect/commit/a7c2265d1072648c9ccc71e2b679f41e00d3904c"
        },
        "date": 1785780171599,
        "tool": "pytest",
        "benches": [
          {
            "name": "benchmarks/bench_perf.py::test_load_certificate",
            "value": 100410.20987257545,
            "unit": "iter/sec",
            "range": "stddev: 0.0000014578305064450637",
            "extra": "mean: 9.959146597433069 usec\nrounds: 9052"
          },
          {
            "name": "benchmarks/bench_perf.py::test_analyze",
            "value": 17382.592761544263,
            "unit": "iter/sec",
            "range": "stddev: 0.000006580271750973504",
            "extra": "mean: 57.52881711710539 usec\nrounds: 1110"
          },
          {
            "name": "benchmarks/bench_perf.py::test_format_json",
            "value": 99913.49868056687,
            "unit": "iter/sec",
            "range": "stddev: 0.0000014437648843156396",
            "extra": "mean: 10.008657620899621 usec\nrounds: 21815"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "committer": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "distinct": true,
          "id": "0aeed98fcb4900dc87508767dd61ab3ab860a13f",
          "message": "docs: update jq examples for schema-2 and vary duplicated examples\n\nThe default --json output is the schema-2 envelope, so the jq recipes now read the per-target objects from .results and use validity.days_to_expiry. Also diversify repeated example commands (revoked/broken hosts, --no-verify contrast) so each occurrence shows something distinct.",
          "timestamp": "2026-08-04T09:42:52+02:00",
          "tree_id": "5f8f61d0a243c51396fb457b394ac7e846fb789a",
          "url": "https://github.com/mangrisano/certinspect/commit/0aeed98fcb4900dc87508767dd61ab3ab860a13f"
        },
        "date": 1785829399751,
        "tool": "pytest",
        "benches": [
          {
            "name": "benchmarks/bench_perf.py::test_load_certificate",
            "value": 96321.33883924133,
            "unit": "iter/sec",
            "range": "stddev: 0.0000014820738948254477",
            "extra": "mean: 10.381915492983158 usec\nrounds: 11289"
          },
          {
            "name": "benchmarks/bench_perf.py::test_analyze",
            "value": 15793.776101550762,
            "unit": "iter/sec",
            "range": "stddev: 0.00001945223528769841",
            "extra": "mean: 63.31608056048178 usec\nrounds: 1142"
          },
          {
            "name": "benchmarks/bench_perf.py::test_format_json",
            "value": 97758.7694915483,
            "unit": "iter/sec",
            "range": "stddev: 0.0000014033196421592565",
            "extra": "mean: 10.229261325619024 usec\nrounds: 24215"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "committer": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "distinct": true,
          "id": "37e64a5e36824a5657704cc72eaee454fafd10e9",
          "message": "docs: use jpick instead of jq in the pipe examples\n\nReplace the jq one-liners with jpick equivalents; since jpick has no sort_by, let certinspect sort the fleet upstream with --sort expiry and jpick handle the iteration and interpolation.",
          "timestamp": "2026-08-04T09:45:40+02:00",
          "tree_id": "0b7401f1c4b424e0ba830bd0b8643cb39347f2f2",
          "url": "https://github.com/mangrisano/certinspect/commit/37e64a5e36824a5657704cc72eaee454fafd10e9"
        },
        "date": 1785829573874,
        "tool": "pytest",
        "benches": [
          {
            "name": "benchmarks/bench_perf.py::test_load_certificate",
            "value": 102323.54323247836,
            "unit": "iter/sec",
            "range": "stddev: 0.0000015255973405529297",
            "extra": "mean: 9.772921933791983 usec\nrounds: 10363"
          },
          {
            "name": "benchmarks/bench_perf.py::test_analyze",
            "value": 17461.63862369735,
            "unit": "iter/sec",
            "range": "stddev: 0.000007738811901017899",
            "extra": "mean: 57.26839396635382 usec\nrounds: 1127"
          },
          {
            "name": "benchmarks/bench_perf.py::test_format_json",
            "value": 99683.2027769346,
            "unit": "iter/sec",
            "range": "stddev: 0.000001411029310662694",
            "extra": "mean: 10.03178040173672 usec\nrounds: 22104"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "committer": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "distinct": true,
          "id": "05e4929e543ad9afba67a513e7bc52749c2cd45f",
          "message": "chore(release): 2.1.0",
          "timestamp": "2026-08-15T00:17:06+02:00",
          "tree_id": "fd2b33399ced7fa01cbd9935fda924b9a55bc5cd",
          "url": "https://github.com/mangrisano/certinspect/commit/05e4929e543ad9afba67a513e7bc52749c2cd45f"
        },
        "date": 1786745853689,
        "tool": "pytest",
        "benches": [
          {
            "name": "benchmarks/bench_perf.py::test_load_certificate",
            "value": 103472.53413700107,
            "unit": "iter/sec",
            "range": "stddev: 0.000001012096148285781",
            "extra": "mean: 9.6644003970751 usec\nrounds: 9066"
          },
          {
            "name": "benchmarks/bench_perf.py::test_analyze",
            "value": 22276.482054889857,
            "unit": "iter/sec",
            "range": "stddev: 0.000004316860572833115",
            "extra": "mean: 44.890391469172414 usec\nrounds: 1055"
          },
          {
            "name": "benchmarks/bench_perf.py::test_format_json",
            "value": 102982.1655111937,
            "unit": "iter/sec",
            "range": "stddev: 0.0000016016627533946533",
            "extra": "mean: 9.710419226825294 usec\nrounds: 21418"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "committer": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "distinct": true,
          "id": "cb3a441dd49deaf110ff5adf957e6108ed41a39c",
          "message": "chore(release): 2.1.1",
          "timestamp": "2026-08-15T00:23:50+02:00",
          "tree_id": "5f4d9bab1117b2e16c399aff4d3a70050113acbd",
          "url": "https://github.com/mangrisano/certinspect/commit/cb3a441dd49deaf110ff5adf957e6108ed41a39c"
        },
        "date": 1786746247792,
        "tool": "pytest",
        "benches": [
          {
            "name": "benchmarks/bench_perf.py::test_load_certificate",
            "value": 99217.06914472731,
            "unit": "iter/sec",
            "range": "stddev: 0.0000013193569956476263",
            "extra": "mean: 10.078910903337674 usec\nrounds: 10483"
          },
          {
            "name": "benchmarks/bench_perf.py::test_analyze",
            "value": 17431.92693742963,
            "unit": "iter/sec",
            "range": "stddev: 0.000006747306094331279",
            "extra": "mean: 57.36600454954935 usec\nrounds: 1099"
          },
          {
            "name": "benchmarks/bench_perf.py::test_format_json",
            "value": 100696.44266873089,
            "unit": "iter/sec",
            "range": "stddev: 0.0000014408292742310652",
            "extra": "mean: 9.930837410908147 usec\nrounds: 14878"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "committer": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "distinct": true,
          "id": "8bca304deb6a2b1e18c06e5e59237dd971d01325",
          "message": "chore(deps): bump minimum dependency versions\n\nUpdate cryptography, pytest, ruff, and prometheus-client minimum\nversions to their latest releases.\n\nCo-Authored-By: Claude Sonnet 5 <noreply@anthropic.com>",
          "timestamp": "2026-08-28T20:59:37+02:00",
          "tree_id": "54fbce37a253b829ca3dc8e67c179aef1bb1edc1",
          "url": "https://github.com/mangrisano/certinspect/commit/8bca304deb6a2b1e18c06e5e59237dd971d01325"
        },
        "date": 1787943600067,
        "tool": "pytest",
        "benches": [
          {
            "name": "benchmarks/bench_perf.py::test_load_certificate",
            "value": 105811.16296868707,
            "unit": "iter/sec",
            "range": "stddev: 0.000001299448830742073",
            "extra": "mean: 9.450798686485776 usec\nrounds: 10963"
          },
          {
            "name": "benchmarks/bench_perf.py::test_analyze",
            "value": 17462.806633871343,
            "unit": "iter/sec",
            "range": "stddev: 0.0000056783331850031636",
            "extra": "mean: 57.26456353587357 usec\nrounds: 1086"
          },
          {
            "name": "benchmarks/bench_perf.py::test_format_json",
            "value": 98301.20883101886,
            "unit": "iter/sec",
            "range": "stddev: 0.000001701096337568783",
            "extra": "mean: 10.17281488083238 usec\nrounds: 21894"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "committer": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "distinct": true,
          "id": "c17ec5db5857ce4f92de1764fd19ab4d4fb88e15",
          "message": "chore(release): 2.2.0",
          "timestamp": "2026-09-03T17:47:06+02:00",
          "tree_id": "fe7909a4b169a5a806dc92ec26e268cd57957349",
          "url": "https://github.com/mangrisano/certinspect/commit/c17ec5db5857ce4f92de1764fd19ab4d4fb88e15"
        },
        "date": 1788450525685,
        "tool": "pytest",
        "benches": [
          {
            "name": "benchmarks/bench_perf.py::test_load_certificate",
            "value": 156728.14950739697,
            "unit": "iter/sec",
            "range": "stddev: 8.734503091619499e-7",
            "extra": "mean: 6.380474746515167 usec\nrounds: 11246"
          },
          {
            "name": "benchmarks/bench_perf.py::test_analyze",
            "value": 35366.618257188115,
            "unit": "iter/sec",
            "range": "stddev: 0.0000028139078226838026",
            "extra": "mean: 28.27525076692212 usec\nrounds: 1304"
          },
          {
            "name": "benchmarks/bench_perf.py::test_format_json",
            "value": 159688.42321227342,
            "unit": "iter/sec",
            "range": "stddev: 0.0000010804726009350733",
            "extra": "mean: 6.262194715710246 usec\nrounds: 26721"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "committer": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "distinct": true,
          "id": "d977a31edb2a4a9d2c1086ea50a80c6bbf26175d",
          "message": "docs: include --require-revocation-check in the exit code 9 table",
          "timestamp": "2026-09-20T15:11:51+02:00",
          "tree_id": "333e4a2f6671a613423378556755624b4d4c9d30",
          "url": "https://github.com/mangrisano/certinspect/commit/d977a31edb2a4a9d2c1086ea50a80c6bbf26175d"
        },
        "date": 1789909953009,
        "tool": "pytest",
        "benches": [
          {
            "name": "benchmarks/bench_perf.py::test_load_certificate",
            "value": 104330.06291412101,
            "unit": "iter/sec",
            "range": "stddev: 0.0000014093630196406085",
            "extra": "mean: 9.584964985817628 usec\nrounds: 11938"
          },
          {
            "name": "benchmarks/bench_perf.py::test_analyze",
            "value": 17421.333846645255,
            "unit": "iter/sec",
            "range": "stddev: 0.000006790914467301712",
            "extra": "mean: 57.400886109106125 usec\nrounds: 1159"
          },
          {
            "name": "benchmarks/bench_perf.py::test_format_json",
            "value": 99268.2783210606,
            "unit": "iter/sec",
            "range": "stddev: 0.0000013983497442049638",
            "extra": "mean: 10.073711531147222 usec\nrounds: 23337"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "committer": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "distinct": true,
          "id": "3555f3f69bd014455570eb836f35674e71a9cd9c",
          "message": "feat: config file, batch --file, concurrent discovery, state diffing, shell completion, Docker image\n\nBump to 2.3.0.\n\n- --config PATH loads default option values from a TOML file, auto-discovered\n  at ~/.config/certinspect/config.toml; explicit flags still override it.\n- --file is now repeatable to inspect several local certificates in one run.\n- --discover/--discover-only query multiple domains concurrently.\n- --state-file/--only-changed report only targets whose status changed since\n  the previous run, for low-noise recurring monitoring.\n- --print-completion {bash,zsh} generates a shell completion script from the\n  live argument parser.\n- Add a Dockerfile for a minimal container image.",
          "timestamp": "2026-09-20T16:27:44+02:00",
          "tree_id": "11a39d9bd265b36a94ba34ff8458cc2b14470eaa",
          "url": "https://github.com/mangrisano/certinspect/commit/3555f3f69bd014455570eb836f35674e71a9cd9c"
        },
        "date": 1789914581652,
        "tool": "pytest",
        "benches": [
          {
            "name": "benchmarks/bench_perf.py::test_load_certificate",
            "value": 105187.59257279645,
            "unit": "iter/sec",
            "range": "stddev: 0.0000014918615031549804",
            "extra": "mean: 9.506824669534451 usec\nrounds: 12485"
          },
          {
            "name": "benchmarks/bench_perf.py::test_analyze",
            "value": 17376.992403362805,
            "unit": "iter/sec",
            "range": "stddev: 0.000008744486967331244",
            "extra": "mean: 57.54735783889043 usec\nrounds: 1129"
          },
          {
            "name": "benchmarks/bench_perf.py::test_format_json",
            "value": 101147.42551022363,
            "unit": "iter/sec",
            "range": "stddev: 0.0000018865381313607109",
            "extra": "mean: 9.88655909881684 usec\nrounds: 22547"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "committer": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "distinct": true,
          "id": "c40f89cd157cd78617534fab828cf92cd32f7ae7",
          "message": "chore(release): 2.3.1",
          "timestamp": "2026-09-20T22:34:03+02:00",
          "tree_id": "8e1e711e76c2e6ef0446a284cc69b8e31d2ac97b",
          "url": "https://github.com/mangrisano/certinspect/commit/c40f89cd157cd78617534fab828cf92cd32f7ae7"
        },
        "date": 1789936470885,
        "tool": "pytest",
        "benches": [
          {
            "name": "benchmarks/bench_perf.py::test_load_certificate",
            "value": 152789.15673803355,
            "unit": "iter/sec",
            "range": "stddev: 0.0000010105339942771957",
            "extra": "mean: 6.5449670732495875 usec\nrounds: 12786"
          },
          {
            "name": "benchmarks/bench_perf.py::test_analyze",
            "value": 34023.0406131164,
            "unit": "iter/sec",
            "range": "stddev: 0.0000029935087298204065",
            "extra": "mean: 29.391846877274244 usec\nrounds: 1489"
          },
          {
            "name": "benchmarks/bench_perf.py::test_format_json",
            "value": 160361.63692715668,
            "unit": "iter/sec",
            "range": "stddev: 8.682352046954522e-7",
            "extra": "mean: 6.235905414549017 usec\nrounds: 26706"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "committer": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "distinct": true,
          "id": "1efffbc8112e1b5c3fcef8bc52eaaa5fd6f91005",
          "message": "chore(release): 2.3.2",
          "timestamp": "2026-09-20T22:59:00+02:00",
          "tree_id": "9d30db9e405a0e835ea2cefe0b40730f56379a6b",
          "url": "https://github.com/mangrisano/certinspect/commit/1efffbc8112e1b5c3fcef8bc52eaaa5fd6f91005"
        },
        "date": 1789937997175,
        "tool": "pytest",
        "benches": [
          {
            "name": "benchmarks/bench_perf.py::test_load_certificate",
            "value": 103943.04351623805,
            "unit": "iter/sec",
            "range": "stddev: 0.0000012871950981683052",
            "extra": "mean: 9.620653447998945 usec\nrounds: 13718"
          },
          {
            "name": "benchmarks/bench_perf.py::test_analyze",
            "value": 17533.725738703517,
            "unit": "iter/sec",
            "range": "stddev: 0.000006750203824245993",
            "extra": "mean: 57.03294410455072 usec\nrounds: 1145"
          },
          {
            "name": "benchmarks/bench_perf.py::test_format_json",
            "value": 99511.73688521457,
            "unit": "iter/sec",
            "range": "stddev: 0.0000020437022136226043",
            "extra": "mean: 10.049065882082697 usec\nrounds: 21751"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "committer": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "distinct": true,
          "id": "67a535f8395e3422cee88b2724989cbb54e16d84",
          "message": "chore(release): 2.3.3",
          "timestamp": "2026-09-22T16:39:55+02:00",
          "tree_id": "4558f9571396c2755fadbbd021c883666b891dfd",
          "url": "https://github.com/mangrisano/certinspect/commit/67a535f8395e3422cee88b2724989cbb54e16d84"
        },
        "date": 1790088026670,
        "tool": "pytest",
        "benches": [
          {
            "name": "benchmarks/bench_perf.py::test_load_certificate",
            "value": 183655.84576508502,
            "unit": "iter/sec",
            "range": "stddev: 7.252423029830585e-7",
            "extra": "mean: 5.444966893561909 usec\nrounds: 16160"
          },
          {
            "name": "benchmarks/bench_perf.py::test_analyze",
            "value": 40852.071969356984,
            "unit": "iter/sec",
            "range": "stddev: 0.0000016733610005622866",
            "extra": "mean: 24.47856257450288 usec\nrounds: 1678"
          },
          {
            "name": "benchmarks/bench_perf.py::test_format_json",
            "value": 187849.21844056854,
            "unit": "iter/sec",
            "range": "stddev: 5.524428522343959e-7",
            "extra": "mean: 5.3234184752085 usec\nrounds: 19583"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "committer": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "distinct": true,
          "id": "a37cf78918f8c100c0803ee161d839c7b3efe333",
          "message": "chore(release): 2.4.0",
          "timestamp": "2026-09-25T19:06:10+02:00",
          "tree_id": "739f430af9ac451e13c2ac50047a79f723da9bb6",
          "url": "https://github.com/mangrisano/certinspect/commit/a37cf78918f8c100c0803ee161d839c7b3efe333"
        },
        "date": 1790355988670,
        "tool": "pytest",
        "benches": [
          {
            "name": "benchmarks/bench_perf.py::test_load_certificate",
            "value": 103494.17210945048,
            "unit": "iter/sec",
            "range": "stddev: 0.0000016253351339987232",
            "extra": "mean: 9.662379819246711 usec\nrounds: 12943"
          },
          {
            "name": "benchmarks/bench_perf.py::test_analyze",
            "value": 17081.922143152526,
            "unit": "iter/sec",
            "range": "stddev: 0.000006245707685292114",
            "extra": "mean: 58.5414212533957 usec\nrounds: 1308"
          },
          {
            "name": "benchmarks/bench_perf.py::test_format_json",
            "value": 100683.55207524964,
            "unit": "iter/sec",
            "range": "stddev: 0.0000014082935467268765",
            "extra": "mean: 9.932108863745814 usec\nrounds: 25463"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "committer": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "distinct": true,
          "id": "3ec9f6f461dbabfca33aac030674fbbe4bb16a22",
          "message": "chore(release): 2.4.1",
          "timestamp": "2026-09-25T19:56:01+02:00",
          "tree_id": "9ee0565c338c7099371692a72530536d74f11bb9",
          "url": "https://github.com/mangrisano/certinspect/commit/3ec9f6f461dbabfca33aac030674fbbe4bb16a22"
        },
        "date": 1790359013811,
        "tool": "pytest",
        "benches": [
          {
            "name": "benchmarks/bench_perf.py::test_load_certificate",
            "value": 102130.69580979145,
            "unit": "iter/sec",
            "range": "stddev: 0.0000024490970705953445",
            "extra": "mean: 9.791375570988015 usec\nrounds: 10725"
          },
          {
            "name": "benchmarks/bench_perf.py::test_analyze",
            "value": 17279.76128641278,
            "unit": "iter/sec",
            "range": "stddev: 0.000006414314803237773",
            "extra": "mean: 57.87116982838809 usec\nrounds: 1107"
          },
          {
            "name": "benchmarks/bench_perf.py::test_format_json",
            "value": 99217.42225387385,
            "unit": "iter/sec",
            "range": "stddev: 0.0000017020724832271317",
            "extra": "mean: 10.07887503306866 usec\nrounds: 22654"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "committer": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "distinct": true,
          "id": "68b6195a270fba881b7ffa9d3c7512042cc46103",
          "message": "chore(release): 2.4.2",
          "timestamp": "2026-09-25T21:27:01+02:00",
          "tree_id": "45704dac0f14a0b6f23977448f5307736d04fb35",
          "url": "https://github.com/mangrisano/certinspect/commit/68b6195a270fba881b7ffa9d3c7512042cc46103"
        },
        "date": 1790364441078,
        "tool": "pytest",
        "benches": [
          {
            "name": "benchmarks/bench_perf.py::test_load_certificate",
            "value": 102611.1582214283,
            "unit": "iter/sec",
            "range": "stddev: 0.0000019480308612597904",
            "extra": "mean: 9.745528822918695 usec\nrounds: 14485"
          },
          {
            "name": "benchmarks/bench_perf.py::test_analyze",
            "value": 16973.0592144478,
            "unit": "iter/sec",
            "range": "stddev: 0.00000601207550401888",
            "extra": "mean: 58.916898089224865 usec\nrounds: 1099"
          },
          {
            "name": "benchmarks/bench_perf.py::test_format_json",
            "value": 100470.26412157645,
            "unit": "iter/sec",
            "range": "stddev: 0.0000017408394466096052",
            "extra": "mean: 9.953193701072848 usec\nrounds: 15209"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "committer": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "distinct": true,
          "id": "bc1f865c89b0be64b464b58b26349723036f5394",
          "message": "chore(release): 2.4.3",
          "timestamp": "2026-09-25T21:48:48+02:00",
          "tree_id": "3843ac44376e077a37c43a10699abcba1b60493b",
          "url": "https://github.com/mangrisano/certinspect/commit/bc1f865c89b0be64b464b58b26349723036f5394"
        },
        "date": 1790365747491,
        "tool": "pytest",
        "benches": [
          {
            "name": "benchmarks/bench_perf.py::test_load_certificate",
            "value": 104817.55807445964,
            "unit": "iter/sec",
            "range": "stddev: 0.0000014996770704440363",
            "extra": "mean: 9.540386347196014 usec\nrounds: 13726"
          },
          {
            "name": "benchmarks/bench_perf.py::test_analyze",
            "value": 16365.129457048726,
            "unit": "iter/sec",
            "range": "stddev: 0.000014269895920473562",
            "extra": "mean: 61.10553556111857 usec\nrounds: 1167"
          },
          {
            "name": "benchmarks/bench_perf.py::test_format_json",
            "value": 100388.39031355044,
            "unit": "iter/sec",
            "range": "stddev: 0.000001540839344224425",
            "extra": "mean: 9.96131123207202 usec\nrounds: 25187"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "committer": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "distinct": true,
          "id": "0e925de27841902f1da4c8b955cbafbe644e2e8f",
          "message": "chore(release): 2.4.4",
          "timestamp": "2026-09-25T21:57:58+02:00",
          "tree_id": "c14b9e28ad5b290797aa1bd420c419757b283227",
          "url": "https://github.com/mangrisano/certinspect/commit/0e925de27841902f1da4c8b955cbafbe644e2e8f"
        },
        "date": 1790366297978,
        "tool": "pytest",
        "benches": [
          {
            "name": "benchmarks/bench_perf.py::test_load_certificate",
            "value": 131409.92806183227,
            "unit": "iter/sec",
            "range": "stddev: 7.886850518448792e-7",
            "extra": "mean: 7.609775111736385 usec\nrounds: 12962"
          },
          {
            "name": "benchmarks/bench_perf.py::test_analyze",
            "value": 27022.455009666264,
            "unit": "iter/sec",
            "range": "stddev: 0.0000060419778708925875",
            "extra": "mean: 37.00626015076305 usec\nrounds: 1207"
          },
          {
            "name": "benchmarks/bench_perf.py::test_format_json",
            "value": 129732.51917856184,
            "unit": "iter/sec",
            "range": "stddev: 0.0000014520882778310212",
            "extra": "mean: 7.708167592302864 usec\nrounds: 24840"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "committer": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "distinct": true,
          "id": "112b283f91669810542a460148cca35518e5c20a",
          "message": "chore(release): 2.4.5",
          "timestamp": "2026-09-25T22:10:45+02:00",
          "tree_id": "ecf2fff4f69c074b5d1081af63f2ce91c6849158",
          "url": "https://github.com/mangrisano/certinspect/commit/112b283f91669810542a460148cca35518e5c20a"
        },
        "date": 1790367067715,
        "tool": "pytest",
        "benches": [
          {
            "name": "benchmarks/bench_perf.py::test_load_certificate",
            "value": 104220.32113898834,
            "unit": "iter/sec",
            "range": "stddev: 0.0000012166026337672868",
            "extra": "mean: 9.595057749499725 usec\nrounds: 11775"
          },
          {
            "name": "benchmarks/bench_perf.py::test_analyze",
            "value": 17272.072257570446,
            "unit": "iter/sec",
            "range": "stddev: 0.000007459114422851994",
            "extra": "mean: 57.896932405530805 usec\nrounds: 1006"
          },
          {
            "name": "benchmarks/bench_perf.py::test_format_json",
            "value": 97136.68943228165,
            "unit": "iter/sec",
            "range": "stddev: 0.000001475725488264465",
            "extra": "mean: 10.2947712738053 usec\nrounds: 24737"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "committer": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "distinct": true,
          "id": "1dea19dd3d0225382ad84becf6b09227c5161fc9",
          "message": "ci: type-check with mypy\n\nRun mypy on src in CI and in the publish gate, so the TypedDict and\nother annotations are enforced instead of being documentation only.",
          "timestamp": "2026-09-25T23:41:01+02:00",
          "tree_id": "7c0427962452b9e2cb5f209360b8914411121ed4",
          "url": "https://github.com/mangrisano/certinspect/commit/1dea19dd3d0225382ad84becf6b09227c5161fc9"
        },
        "date": 1790372559511,
        "tool": "pytest",
        "benches": [
          {
            "name": "benchmarks/bench_perf.py::test_load_certificate",
            "value": 181511.5250786081,
            "unit": "iter/sec",
            "range": "stddev: 6.360969111081333e-7",
            "extra": "mean: 5.509292038436264 usec\nrounds: 11656"
          },
          {
            "name": "benchmarks/bench_perf.py::test_analyze",
            "value": 38505.32846796275,
            "unit": "iter/sec",
            "range": "stddev: 0.000002005412352728878",
            "extra": "mean: 25.97043162044498 usec\nrounds: 1265"
          },
          {
            "name": "benchmarks/bench_perf.py::test_format_json",
            "value": 182674.13013289546,
            "unit": "iter/sec",
            "range": "stddev: 7.406535659604531e-7",
            "extra": "mean: 5.474228886556076 usec\nrounds: 21941"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "committer": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "distinct": true,
          "id": "c1da6adced651f50f319fbcfacc8f02cf75d428a",
          "message": "refactor(formatter): tighten type annotations\n\nType the CT inventory record with its real value types and drop _isoformat: every caller passes a datetime, so call .isoformat() directly.",
          "timestamp": "2026-09-26T00:09:28+02:00",
          "tree_id": "e1d0ee6c3f17439a6074ad5fc2f539c29bbac849",
          "url": "https://github.com/mangrisano/certinspect/commit/c1da6adced651f50f319fbcfacc8f02cf75d428a"
        },
        "date": 1790374211829,
        "tool": "pytest",
        "benches": [
          {
            "name": "benchmarks/bench_perf.py::test_load_certificate",
            "value": 99152.08869192551,
            "unit": "iter/sec",
            "range": "stddev: 0.0000019935198935650287",
            "extra": "mean: 10.085516232614024 usec\nrounds: 11212"
          },
          {
            "name": "benchmarks/bench_perf.py::test_analyze",
            "value": 22003.105537446492,
            "unit": "iter/sec",
            "range": "stddev: 0.000004878779914785467",
            "extra": "mean: 45.44812996047885 usec\nrounds: 1008"
          },
          {
            "name": "benchmarks/bench_perf.py::test_format_json",
            "value": 102666.68940741438,
            "unit": "iter/sec",
            "range": "stddev: 0.0000011171375003581462",
            "extra": "mean: 9.740257582784997 usec\nrounds: 21562"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "committer": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "distinct": true,
          "id": "e70a9d37c40db74efa2e5fa9f46f8e707afebcdb",
          "message": "chore(release): 2.5.0",
          "timestamp": "2026-11-17T12:05:12+01:00",
          "tree_id": "883de5acd12d9cbd2d228dc6b835228f77842456",
          "url": "https://github.com/mangrisano/certinspect/commit/e70a9d37c40db74efa2e5fa9f46f8e707afebcdb"
        },
        "date": 1794913533268,
        "tool": "pytest",
        "benches": [
          {
            "name": "benchmarks/bench_perf.py::test_load_certificate",
            "value": 132614.66375658195,
            "unit": "iter/sec",
            "range": "stddev: 0.0000011792214811876574",
            "extra": "mean: 7.540644237016871 usec\nrounds: 15426"
          },
          {
            "name": "benchmarks/bench_perf.py::test_analyze",
            "value": 27161.479172357573,
            "unit": "iter/sec",
            "range": "stddev: 0.000012277184164639228",
            "extra": "mean: 36.81684615386142 usec\nrounds: 1248"
          },
          {
            "name": "benchmarks/bench_perf.py::test_format_json",
            "value": 122191.17643870522,
            "unit": "iter/sec",
            "range": "stddev: 9.80985066313684e-7",
            "extra": "mean: 8.183896981314605 usec\nrounds: 25044"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "committer": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "distinct": true,
          "id": "8635cf42ef76a5c43f3347c0b723fb800b903c55",
          "message": "chore(release): 2.5.1",
          "timestamp": "2026-11-17T12:46:13+01:00",
          "tree_id": "7d99a5ff9040c080376fefd8162767a8fc31d15e",
          "url": "https://github.com/mangrisano/certinspect/commit/8635cf42ef76a5c43f3347c0b723fb800b903c55"
        },
        "date": 1794916000598,
        "tool": "pytest",
        "benches": [
          {
            "name": "benchmarks/bench_perf.py::test_load_certificate",
            "value": 148368.7011515312,
            "unit": "iter/sec",
            "range": "stddev: 8.999461624537769e-7",
            "extra": "mean: 6.739965991740299 usec\nrounds: 13291"
          },
          {
            "name": "benchmarks/bench_perf.py::test_analyze",
            "value": 31957.614541289404,
            "unit": "iter/sec",
            "range": "stddev: 0.000009560003022060732",
            "extra": "mean: 31.2914469478939 usec\nrounds: 1376"
          },
          {
            "name": "benchmarks/bench_perf.py::test_format_json",
            "value": 148110.3031429246,
            "unit": "iter/sec",
            "range": "stddev: 9.151368799563908e-7",
            "extra": "mean: 6.7517247536453455 usec\nrounds: 27499"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "committer": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "distinct": true,
          "id": "3ba78ffa8935c4b2a7951ddef9e102f59e5c95d9",
          "message": "chore(release): 2.6.0",
          "timestamp": "2026-11-19T09:37:48+01:00",
          "tree_id": "f05853635abdc684a8b44e5e6f3792b899fe3594",
          "url": "https://github.com/mangrisano/certinspect/commit/3ba78ffa8935c4b2a7951ddef9e102f59e5c95d9"
        },
        "date": 1795077498025,
        "tool": "pytest",
        "benches": [
          {
            "name": "benchmarks/bench_perf.py::test_load_certificate",
            "value": 147781.65021816673,
            "unit": "iter/sec",
            "range": "stddev: 9.80646580595432e-7",
            "extra": "mean: 6.7667399743048104 usec\nrounds: 14787"
          },
          {
            "name": "benchmarks/bench_perf.py::test_analyze",
            "value": 32509.262086218107,
            "unit": "iter/sec",
            "range": "stddev: 0.000013144906739895951",
            "extra": "mean: 30.760464428503205 usec\nrounds: 1251"
          },
          {
            "name": "benchmarks/bench_perf.py::test_format_json",
            "value": 143954.33774222978,
            "unit": "iter/sec",
            "range": "stddev: 9.424607149943606e-7",
            "extra": "mean: 6.946647219416471 usec\nrounds: 25642"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "committer": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "distinct": true,
          "id": "17fc965373d6b18fcb79c90965af43e7685c6e08",
          "message": "fix(cli): reject non-finite timeouts, config version key, and proxy override\n\nReject NaN/inf timeout flags, disallow 'version' in config.toml, include\n(proxy, no_proxy) in exclusive_groups so CLI --no-proxy overrides config\nproxy, and fsync atomic state-file writes before os.replace.",
          "timestamp": "2026-11-25T16:17:39+01:00",
          "tree_id": "03ce4492372ce9479e2f70e23662d9102d2fb6f9",
          "url": "https://github.com/mangrisano/certinspect/commit/17fc965373d6b18fcb79c90965af43e7685c6e08"
        },
        "date": 1795619986276,
        "tool": "pytest",
        "benches": [
          {
            "name": "benchmarks/bench_perf.py::test_load_certificate",
            "value": 133983.9149601552,
            "unit": "iter/sec",
            "range": "stddev: 9.010826795620588e-7",
            "extra": "mean: 7.463582477772685 usec\nrounds: 14222"
          },
          {
            "name": "benchmarks/bench_perf.py::test_analyze",
            "value": 28067.153152334082,
            "unit": "iter/sec",
            "range": "stddev: 0.000002889632473484189",
            "extra": "mean: 35.62883611930693 usec\nrounds: 1196"
          },
          {
            "name": "benchmarks/bench_perf.py::test_format_json",
            "value": 123608.38061925702,
            "unit": "iter/sec",
            "range": "stddev: 8.362657284877888e-7",
            "extra": "mean: 8.090066344936886 usec\nrounds: 22383"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "committer": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "distinct": true,
          "id": "8c7bf56cede08a92dfd245876a719ce8f34a056e",
          "message": "chore(release): 2.7.0",
          "timestamp": "2026-11-26T11:53:56+01:00",
          "tree_id": "568c93680079db5aa3434dd5da588c0849e63196",
          "url": "https://github.com/mangrisano/certinspect/commit/8c7bf56cede08a92dfd245876a719ce8f34a056e"
        },
        "date": 1795690456469,
        "tool": "pytest",
        "benches": [
          {
            "name": "benchmarks/bench_perf.py::test_load_certificate",
            "value": 106900.79067552506,
            "unit": "iter/sec",
            "range": "stddev: 0.0000011412740226819695",
            "extra": "mean: 9.354467761003663 usec\nrounds: 12733"
          },
          {
            "name": "benchmarks/bench_perf.py::test_analyze",
            "value": 17036.11684239927,
            "unit": "iter/sec",
            "range": "stddev: 0.000006553742723795649",
            "extra": "mean: 58.69882258093069 usec\nrounds: 1116"
          },
          {
            "name": "benchmarks/bench_perf.py::test_format_json",
            "value": 92514.10311536946,
            "unit": "iter/sec",
            "range": "stddev: 0.0000012452487070150716",
            "extra": "mean: 10.809162779786696 usec\nrounds: 23025"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "committer": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "distinct": true,
          "id": "9e0be1a105447e4ee2fc9768d0f6621b8795b6f5",
          "message": "chore(release): 2.8.0",
          "timestamp": "2026-12-04T15:49:44+01:00",
          "tree_id": "3fbd81ca2a8e1a01a36da77e1b63459fdc6d5524",
          "url": "https://github.com/mangrisano/certinspect/commit/9e0be1a105447e4ee2fc9768d0f6621b8795b6f5"
        },
        "date": 1796395801278,
        "tool": "pytest",
        "benches": [
          {
            "name": "benchmarks/bench_perf.py::test_load_certificate",
            "value": 165099.24238843887,
            "unit": "iter/sec",
            "range": "stddev: 7.836882838206549e-7",
            "extra": "mean: 6.056962985010193 usec\nrounds: 13373"
          },
          {
            "name": "benchmarks/bench_perf.py::test_analyze",
            "value": 34668.41110468572,
            "unit": "iter/sec",
            "range": "stddev: 0.000002454851667384718",
            "extra": "mean: 28.84470237128467 usec\nrounds: 1223"
          },
          {
            "name": "benchmarks/bench_perf.py::test_format_json",
            "value": 168351.29981029374,
            "unit": "iter/sec",
            "range": "stddev: 6.463433564558507e-7",
            "extra": "mean: 5.939960078281829 usec\nrounds: 22469"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "committer": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "distinct": true,
          "id": "e38093db25a4fa1c7e809944b984ea03dad532ce",
          "message": "chore(release): 2.8.1",
          "timestamp": "2026-12-04T15:52:05+01:00",
          "tree_id": "3deb696fdb30df747f6cb8717a1fa9e8ac9f6e71",
          "url": "https://github.com/mangrisano/certinspect/commit/e38093db25a4fa1c7e809944b984ea03dad532ce"
        },
        "date": 1796395947749,
        "tool": "pytest",
        "benches": [
          {
            "name": "benchmarks/bench_perf.py::test_load_certificate",
            "value": 104835.13419200954,
            "unit": "iter/sec",
            "range": "stddev: 0.0000016465969762886926",
            "extra": "mean: 9.538786855258484 usec\nrounds: 12081"
          },
          {
            "name": "benchmarks/bench_perf.py::test_analyze",
            "value": 15345.032184126196,
            "unit": "iter/sec",
            "range": "stddev: 0.000007316356877580805",
            "extra": "mean: 65.16767042264394 usec\nrounds: 1065"
          },
          {
            "name": "benchmarks/bench_perf.py::test_format_json",
            "value": 91170.84475410775,
            "unit": "iter/sec",
            "range": "stddev: 0.0000017823753557292877",
            "extra": "mean: 10.968418716499219 usec\nrounds: 22034"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "committer": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "distinct": true,
          "id": "d0c28b559e212596023681e1c9abb528d29902a0",
          "message": "chore(release): 2.9.0",
          "timestamp": "2026-12-04T16:04:11+01:00",
          "tree_id": "f8632e625ef3d92f4efedc1105b7edc52145c734",
          "url": "https://github.com/mangrisano/certinspect/commit/d0c28b559e212596023681e1c9abb528d29902a0"
        },
        "date": 1796396669725,
        "tool": "pytest",
        "benches": [
          {
            "name": "benchmarks/bench_perf.py::test_load_certificate",
            "value": 134432.73453615102,
            "unit": "iter/sec",
            "range": "stddev: 0.0000012182591152999482",
            "extra": "mean: 7.438664425375388 usec\nrounds: 16062"
          },
          {
            "name": "benchmarks/bench_perf.py::test_analyze",
            "value": 26440.93327870921,
            "unit": "iter/sec",
            "range": "stddev: 0.000003301752890403611",
            "extra": "mean: 37.82014762713466 usec\nrounds: 1138"
          },
          {
            "name": "benchmarks/bench_perf.py::test_format_json",
            "value": 121979.85743178483,
            "unit": "iter/sec",
            "range": "stddev: 0.0000011626503537028678",
            "extra": "mean: 8.198074838374303 usec\nrounds: 23357"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "committer": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "distinct": true,
          "id": "8c326ed0a812b20e87ef98e9a568b79435178c7b",
          "message": "refactor: extract reloadable targets, inventory entry parser, and meta-metrics formatter",
          "timestamp": "2026-12-04T16:24:31+01:00",
          "tree_id": "d06127a83cfffd1a03d169dce9deaa1be0a5bdb4",
          "url": "https://github.com/mangrisano/certinspect/commit/8c326ed0a812b20e87ef98e9a568b79435178c7b"
        },
        "date": 1796397892826,
        "tool": "pytest",
        "benches": [
          {
            "name": "benchmarks/bench_perf.py::test_load_certificate",
            "value": 133296.16761897504,
            "unit": "iter/sec",
            "range": "stddev: 0.0000012909781431430726",
            "extra": "mean: 7.502091154326986 usec\nrounds: 14086"
          },
          {
            "name": "benchmarks/bench_perf.py::test_analyze",
            "value": 25872.25463266569,
            "unit": "iter/sec",
            "range": "stddev: 0.000002639893325037111",
            "extra": "mean: 38.65144395793878 usec\nrounds: 1142"
          },
          {
            "name": "benchmarks/bench_perf.py::test_format_json",
            "value": 126155.7690442161,
            "unit": "iter/sec",
            "range": "stddev: 0.000001011591794685637",
            "extra": "mean: 7.926708446044286 usec\nrounds: 23656"
          }
        ]
      }
    ]
  }
}