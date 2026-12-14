MOVfuscator recovery
====================

angr can turn a table-driven i386 ELF entry into C pseudocode. The analysis
follows the MOV stream statically, recovers decisions and library calls,
and passes structured AIL to the ordinary C code generator. It never runs
the executable or calls its signal handlers on the host.

Using the command line
----------------------

For a supported entry, normal C decompilation tries recovery automatically.
For example, with the angr-examples checkout next to angr, run

.. code-block:: console

   $ angr decompile ../angr-examples/examples/0ctf_momo_3/momo --no-colors

The command groups the entry and its verified runtime fragments only if
they account for all the requested code. Other application functions keep
the ordinary function listing. Selecting just the entry with
``--functions _start`` also permits entry recovery.

* ``--movfuscator`` requests only the recovered entry and skips CFG recovery.
  It exits with a diagnostic if the interpreter cannot recover every path.
* ``--movfuscator-budget 25000000`` enables entry-only recovery with a larger
  instruction budget. Use this for long, bounded computations.
* ``--no-movfuscator`` uses the ordinary C pipeline, including for the entry.

Using the analysis
------------------

The direct analysis needs only a loaded project.

.. code-block:: python

   import angr

   project = angr.Project("sample", auto_load_libs=False)
   result = project.analyses.MovfuscatorDecompiler(max_instructions=1_000_000)
   if result.codegen is None:
       print(result.reason)
   else:
       print(result.text)
       graph = result.ail_graph
       sequence = result.seq_node

``ail_graph`` contains AIL blocks with explicit jumps. The block index
distinguishes repeated visits to the same native address. ``seq_node`` holds
the structured body. The code generator retains instruction mappings, so a
caller can look up a recovered expression by native address. The generated
``main`` has a private knowledge base. Recovery leaves the native function
name and prototype intact.

The regular ``Decompiler`` tries recovery for the entry when generating C.
If recovery fails, it continues with the usual pipeline. To inspect the
original instruction-level decompilation, turn recovery off.

.. code-block:: python

   cfg = project.analyses.CFGFast(normalize=True)
   native = project.analyses.Decompiler(
       project.entry, cfg=cfg, options=[("demovfuscate", False)]
   )

Interpreting the result
-----------------------

angr verifies arithmetic tables by their contents, tracks partial registers
and private writes, and follows supported direct and signal-based transfers.
It models selected calls to ``printf``, ``puts``, ``getchar``, ``putchar``,
``fgets``, ``open``, ``read``, ``strlen``, ``strcmp``, ``sigaction`` and exit routines.
A length check on the same input can turn adjacent byte checks into a
``strcmp``. A prefix check keeps its byte count in a ``memcmp``.
Single-field prompts such as ``Password:`` can supply local names.

The pseudocode describes observable behavior. Constant calculations may
collapse to output values, and an inferred loop describes an output sequence
at one call site. The renderer zero-fills input buffers, guards empty-string
truncation and simplifies short reads and uninitialized bytes. A recovered
``return argc;`` reflects the argument passed to the exit routine. The text
omits C headers and may differ from the original source.

The default budget is one million interpreted instructions shared by all
paths. Unsupported instructions, calls, ambiguous transfers and exhausted
budgets stop recovery without publishing partial output.
