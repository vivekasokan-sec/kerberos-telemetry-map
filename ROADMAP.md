# Roadmap

Version 0.1.0 is the catalog, the audit-gap command, the labelled score, and the public-dataset check.

## 0.2.0

`evaluate` accepts a local `.evtx` the way `validate-public` already does, and it prints which version-2 fields (`ServiceAvailableKeys`, `AccountAvailableKeys`, `RequestTicketHash`, `ResponseTicket`) are missing. A 2020 log can then be told apart from a rule that had the fields and stayed quiet.

## 0.3.0

One case can be several files, including more than one domain controller. The TGT-hash and silver-ticket absence checks can then see a 4768 or 4769 that today sits in a different export.

## 0.4.0

The operator supplies the Kerberoasting, guessing, and spraying thresholds. The built-in values (three services in five minutes, five failures in ten minutes) stay the default and stay visible in the catalog.
