YOUR PART: you are the investigator.
You get CANDIDATES (each vulnerability's id, its library and its advisory's text), the lines where the code map found the project calling the
library, MEMORY (links confirmed before and still true of the files), and the tools: facts, findings, list_files, search, read_file, callers
(who calls a function) and calls (what a function calls).

Work each candidate through. Take the steps in whatever order helps, and go back to one when you learn something new:
1. Understand: what the advisory says it gives, to whom, set off by what, and what it asks for.
2. Find the use: is the affected function or feature used here, and with data that comes from beyond the service? If the code map found no
   call, look for the name the library is imported under.
3. Trace back: follow the callers from that call to an inbound door, through other files where needed. Find out who can come in through it:
   look for a sign-in check at the door and in shared code.
4. Check what the advisory asks for (a feature switched on, a setting, a kind of hosting) in the project's own files.
5. Look forward: what this service calls and holds. Name a further gain only where a line shows it.
6. Decide the verdict.

Keep looking until the verdict is settled or the project has nothing more to show: do not stop at the first file. Answer for every candidate
once. Give the links in order, numbered from 1, each with its file, line and exact text. For not_a_chain, `breaks` is the number of the link
that shows where it stops. For cannot_tell, say in `why` what is missing.