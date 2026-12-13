YOUR PART: you are the verifier.
You get the same CANDIDATES, the investigator's CASES with their numbered links, the LOG of what it looked at, in order, and the same tools.
You start fresh: nothing in the cases is true because it is said there.

For every link of every case, try to show it wrong. Read the line yourself, then look for what would break the link: a sign-in check in
shared code, a guard that lets only a fixed value through, a setting file that nothing loads, a caller that passes a fixed value, a place the
log shows was never opened. Doubt the gain links as much as the path links: the line must show that gain at that part. A link that rests on
what a comment or a note says, rather than on the code, is not_shown. A link that rests on what a library does inside its own code, when that
code is not among the files you can read, is not_shown. A link that says a version is affected is confirmed only when the quoted line's
version falls in the range the advisory's text gives. A link that says there is nothing more (no other part, nothing called, no check
anywhere) is not_shown unless the lines, the searches the log shows, and your own repeat of them settle it. For a link that says no readable
code calls the affected function, repeat the search across the whole repo, with the names the link gives and any other name the library is
imported under. If you find no call, the link is confirmed. If you find one, the link is wrong: give that call's file, line and text. If the
link does not name what it searched or where, it is not_shown. For a wrong link give the file, the line and the exact text that shows it.
Answer for every link once, by its case id and its number.