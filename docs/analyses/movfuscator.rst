Decompiling MOVfuscator programs
================================

`MOVfuscator <https://github.com/xoreaxeaxeax/movfuscator>`_ can compile
arithmetic and control flow into sequences of x86 MOV instructions. For
example, a pair of loads can select a row and a column of a table whose
entries are the XOR of their indices. Following the ordinary control flow
graph misses decisions encoded by these table lookups and conditional
stores.

For supported i386 ELF executables, angr can recover an approximate Python
program starting at the ELF entry point. The analysis is opt-in and does
not execute the binary, install signal handlers or open files named by the
program.

Using the CLI
-------------

With the `angr examples <https://github.com/angr/angr-examples>`_ repository
next to the angr checkout, run

.. code-block:: console

   $ angr decompile ../angr-examples/examples/0ctf_momo_3/momo --movfuscator --no-colors

The output contains a Python ``main()`` function and an entry guard. Use the
output for inspection. It can contain file reads or other operations from
the input program. Review it before running it.

The command analyzes the whole entry point. It cannot be combined with
``--functions``, ``--scope-to-functions``, ``--blob`` or another output mode.
If any path is unsupported, the command exits with a diagnostic on stderr
and emits no Python. Omit ``--movfuscator`` to use the regular decompiler.

Using the analysis
------------------

.. code-block:: python

   import angr

   project = angr.Project("sample", auto_load_libs=False)
   result = project.analyses.MovfuscatorDecompiler()
   if result.text is None:
       print(result.reason)
   else:
       print(result.text)

The analysis needs no prior CFG recovery. On success, use
``result.map_addr_to_pos.get_nearest_pos(addr)`` to locate the generated
statement nearest a native instruction address. The reverse lookup
``result.map_pos_to_addr.get_node(offset)`` gives the first instruction
address associated with a generated line. Some lines, such as imports,
have no corresponding address.

What is recovered
-----------------

The interpreter validates lookup tables against their contents, tracks
partial registers and unaligned writes in a private memory overlay, and
follows both outcomes of symbolic branches. It recognizes direct transfers
and the compiler's signal-based transfer to imported functions. It checks
the saved return address before resuming after a returning jump.

The analysis simplifies independent constraints on each input byte over
all 256 possible values. Adjacent checks can become a slice comparison.
A matching length check with the same failure path can turn the slice into
a whole-string comparison. For example, a bounded input and a pair of
range checks can produce

.. code-block:: python

   line = sys.stdin.buffer.readline(7)
   if b'1' <= line[:1] <= b'5':
       print('weekday')
   elif line[:1] in (b'6', b'7'):
       print('weekend')
   else:
       print('invalid')

The modeled operations include selected integer, character and string
``printf`` formats, ``puts``, ``getchar``, ``putchar``, stdin ``fgets``,
read-only ``open``, bounded ``read``, ``strlen``, zero tests of ``strcmp``
and program termination.

Limits
------

* The result describes observable effects. Constant computations can reduce
  to printed values. A recovered loop may summarize repeated output at one
  call site. It need not reflect the original algorithm.
* Short reads, uninitialized memory, encoding and I/O errors are approximate.
  For example, indexing beyond a short input can yield zero in place of an
  uninitialized byte. A recovered ``return len(sys.argv)`` can reflect an
  exit argument supplied by the startup routine.
* The interpreter requires a supported termination on every explored path.
  Unknown transfers, modified lookup tables and unresolved effects stop
  recovery. It limits the executable entry section to 512 KiB and shares
  a budget of 16 path splits, 256 external calls and one million interpreted
  instructions across all paths. To adjust the instruction limit, pass
  ``max_instructions`` to ``MovfuscatorDecompiler``.

The standard tests include self-contained synthetic instruction streams.
To also compile fresh stripped executables with a local MOVfuscator
installation, set ``ANGR_TEST_MOVCC`` to the path of its ``movcc`` driver
and run ``python -m pytest tests/analyses/decompiler/test_movfuscator.py``.
