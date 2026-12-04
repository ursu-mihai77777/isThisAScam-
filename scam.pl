%  SCAM DETECTOR - KNOWLEDGE BASE (First-Order Logic in Prolog)
%
%  A message is described by the warning signs it contains:
%      has(Message, Sign).
%  From these facts the rules deduce:
%      scam(M, Type)     which scam pattern the message matches
%      verdict(M, Level) the risk level: high / medium / low / none
%      why(M, Type, P)   the proof tree that explains the conclusion


% clause/2 (used by the explanation part) can only read dynamic predicates.
:- dynamic([has/2, critical/1, impersonates_institution/1, credential_request/1,
            money_request/1, scam/2, high_risk/1, warning_count/2, risk/2]).


% 1. FACTS: the warning signs   sign(Id, Group, Description)

sign(claims_courier,        claim,    'Claims to be a courier or the post office').
sign(claims_bank,           claim,    'Claims to be your bank').
sign(claims_authority,      claim,    'Claims to be the police or another authority').
sign(claims_family,         claim,    'Claims to be a family member').
sign(claims_marketplace,    claim,    'About an item on a selling site (OLX, Vinted)').
sign(asks_payment_via_link, request,  'Asks you to pay through a link').
sign(asks_card_details,     request,  'Asks for card number, expiry date or CVV').
sign(asks_otp_code,         request,  'Asks for a code received by SMS').
sign(asks_login,            request,  'Asks you to log in or reactivate an account').
sign(asks_remote_access,    request,  'Asks you to install AnyDesk / TeamViewer').
sign(asks_money_transfer,   request,  'Asks you to send money').
sign(asks_safe_account,     request,  'Asks you to move money to a "safe account"').
sign(offers_money_via_link, request,  'Says you will RECEIVE money through a link').
sign(urgency,               pressure, 'Creates urgency (24h, immediately)').
sign(threat,                pressure, 'Threatens you (blocked account, fine, criminal case)').
sign(secrecy,               pressure, 'Asks you to keep it secret').
sign(small_fee,             bait,     'Asks for a small fee').
sign(prize_or_gift,         bait,     'Says you won a prize').
sign(guaranteed_returns,    bait,     'Promises guaranteed profits').
sign(famous_endorsement,    bait,     'Says a famous person recommends it').
sign(suspicious_link,       technical,'Link that is not the official website').
sign(new_number,            technical,'Comes from a new or unknown number').

% Critical signs: no real bank, courier or authority ever asks for these.
critical(asks_otp_code).
critical(asks_card_details).
critical(asks_remote_access).
critical(asks_safe_account).


% GENERAL RULES

% R1. Every sign except a plain claim is a warning.
%     FOL: forall s (exists g,d Sign(s,g,d) and g != claim) -> Warning(s)
warning(S) :- sign(S, G, _), G \= claim.

% R2. Pretends to be an institution.   (an OR becomes several clauses)
%     FOL: forall m Has(m,claims_bank) or Has(m,claims_courier) or Has(m,claims_authority)
%                   -> ImpersonatesInstitution(m)
impersonates_institution(M) :- has(M, claims_bank).
impersonates_institution(M) :- has(M, claims_courier).
impersonates_institution(M) :- has(M, claims_authority).

% R3. Asks for credentials.
%     FOL: forall m Has(m,asks_login) or Has(m,asks_card_details) or Has(m,asks_otp_code)
%                   -> CredentialRequest(m)
credential_request(M) :- has(M, asks_login).
credential_request(M) :- has(M, asks_card_details).
credential_request(M) :- has(M, asks_otp_code).

% R4. Asks for money.
%     FOL: forall m Has(m,asks_payment_via_link) or Has(m,asks_money_transfer) -> MoneyRequest(m)
money_request(M) :- has(M, asks_payment_via_link).
money_request(M) :- has(M, asks_money_transfer).

%  SCAM PATTERNS   scam(Message, Type)

% S1. FOL: forall m Has(m,claims_courier) and Has(m,asks_payment_via_link) -> Scam(m,fake_courier_fee)
scam(M, fake_courier_fee)    :- has(M, claims_courier), has(M, asks_payment_via_link).
% S2. FOL: forall m Has(m,claims_bank) and CredentialRequest(m) -> Scam(m,bank_phishing)
scam(M, bank_phishing)       :- has(M, claims_bank), credential_request(M).
% S3. FOL: forall m ImpersonatesInstitution(m) and Has(m,asks_safe_account) -> Scam(m,safe_account)
scam(M, safe_account)        :- impersonates_institution(M), has(M, asks_safe_account).
% S4. FOL: forall m ImpersonatesInstitution(m) and Has(m,asks_remote_access) -> Scam(m,fake_support)
scam(M, fake_support)        :- impersonates_institution(M), has(M, asks_remote_access).
% S5. FOL: forall m Has(m,claims_family) and Has(m,new_number) and MoneyRequest(m) -> Scam(m,hi_mum)
scam(M, hi_mum)              :- has(M, claims_family), has(M, new_number), money_request(M).
% S6. FOL: forall m Has(m,claims_marketplace) and Has(m,offers_money_via_link) -> Scam(m,fake_buyer)
scam(M, fake_buyer)          :- has(M, claims_marketplace), has(M, offers_money_via_link).
% S7. FOL: forall m Has(m,claims_authority) and Has(m,threat) and MoneyRequest(m) -> Scam(m,fake_fine)
scam(M, fake_fine)           :- has(M, claims_authority), has(M, threat), money_request(M).
% S8. FOL: forall m Has(m,prize_or_gift) and Has(m,small_fee) -> Scam(m,fake_prize)
scam(M, fake_prize)          :- has(M, prize_or_gift), has(M, small_fee).
% S9. FOL: forall m Has(m,guaranteed_returns) and Has(m,famous_endorsement) -> Scam(m,investment)
scam(M, investment)          :- has(M, guaranteed_returns), has(M, famous_endorsement).


%  RISK LEVEL   (\+ = negation as failure: "cannot be proved")

% R5. FOL: forall m (exists t Scam(m,t)) or (exists s Has(m,s) and Critical(s)) -> HighRisk(m)
high_risk(M) :- scam(M, _).
high_risk(M) :- has(M, S), critical(S).

% R6. Count the warning signs of a message.
warning_count(M, N) :- findall(S, (has(M, S), warning(S)), L), length(L, N).

% R7. FOL: HighRisk(m) -> Risk(m,high)
%          not HighRisk(m) and Count(m) >= 2 -> Risk(m,medium)
%          not HighRisk(m) and Count(m) = 1  -> Risk(m,low)
%          not HighRisk(m) and Count(m) = 0  -> Risk(m,none)
risk(M, high)   :- high_risk(M).
risk(M, medium) :- \+ high_risk(M), warning_count(M, N), N >= 2.
risk(M, low)    :- \+ high_risk(M), warning_count(M, 1).
risk(M, none)   :- \+ high_risk(M), warning_count(M, 0).

verdict(M, Level) :- once(risk(M, Level)).


% EXPLANATION: the meta-interpreter prove(Goal, ProofTree)

% Prolog running Prolog: it proves a goal the same way the engine does,
% but also returns the proof tree (which rules and facts were used).
prove(true, true) :- !.
prove((A, B), and(PA, PB)) :- !, prove(A, PA), prove(B, PB).
prove(\+ G, not(G)) :- !, \+ G.
prove(G, fact(G)) :- clause(G, true).
prove(G, rule(G, P)) :- clause(G, Body), Body \== true, prove(Body, P).

why(M, Type, Proof) :- prove(scam(M, Type), Proof).


% ADVICE   info(Type, Name, HowItWorks, WhatToDo)

info(fake_courier_fee, 'Fake courier fee',
     'A "held" parcel needs a tiny fee; the payment page steals your card.',
     'Do not open the link. Track the parcel only in the courier''s official app.').
info(bank_phishing, 'Bank phishing',
     'A fake bank page collects your login or card details.',
     'Open your bank app yourself or call the number on the back of your card.').
info(safe_account, '"Safe account" scam',
     'A fake bank or police officer asks you to move your money; the account is theirs.',
     'Hang up. No bank or police officer ever asks you to move money.').
info(fake_support, 'Fake technical support',
     'A fake technician takes control of your phone or PC through a remote-access app.',
     'Do not install anything. If you did, uninstall it and call your bank.').
info(hi_mum, '"Hi Mum, this is my new number"',
     'Someone pretends to be your child on a new number and asks for money.',
     'Call your relative on the old number you know.').
info(fake_buyer, 'Fake buyer on a selling site',
     'A "buyer" sends a link to "receive the money"; the page takes money instead.',
     'To receive money you never enter card details. Stay on the platform.').
info(fake_fine, 'Fake fine',
     'A fake police or tax message threatens you unless you pay a fine through a link.',
     'Authorities do not collect fines through SMS links.').
info(fake_prize, 'Fake prize',
     'You "won" something you never entered for, but must pay a small fee.',
     'You cannot win a contest you never entered. Do not pay.').
info(investment, 'Investment scam',
     'Guaranteed profits, often with a famous face; the money cannot be withdrawn.',
     'Guaranteed profits do not exist. Do not send money.').

already_acted('Call your bank and block your card (number on the back of the card).').
already_acted('Change the passwords you typed in, starting with e-mail and banking.').
already_acted('Report it to DNSC: phone 1911 or pnrisc.dnsc.ro.').
already_acted('If you lost money, file a complaint with the Police.').


% EXAMPLE MESSAGES   example(Id, Text)  +  their signs

example(courier, 'Courier: Your parcel is being held at our depot. Pay the 2.99 EUR fee within 24h: parcel-delivery-ro.info/track').
example(bank, 'Bank: Your account has been temporarily blocked. Reactivate it by entering your card details: secure-bank-verify.com').
example(safe_call, 'Hello, I am calling from your bank''s fraud department. Someone is trying to empty your account. You must urgently move your money to a safe account.').
example(mum, 'Hi Mum, my phone broke, this is my new number. I urgently need 300 EUR, I will pay you back tomorrow. Don''t tell Dad.').
example(olx_buyer, 'Hi, I want to buy your item on OLX. I have already paid, open this link to receive the money: olx-payment-delivery.com').
example(police, 'Police: You have an unpaid fine of 50 EUR. Pay within 48h to avoid a criminal case: police-fines-online.net').
example(invest, 'Invest 250 EUR and earn 1000 EUR a day! Recommended by a famous billionaire. Guaranteed profit.').
example(contest, 'Congratulations! You have been selected for a special reward. Reply within 24h.').
example(real_bank, 'Bank: A 120.50 EUR transaction was made with your card ****1234. If you do not recognise it, call the number on the back of your card.').

has(courier, claims_courier).   has(courier, asks_payment_via_link).
has(courier, small_fee).        has(courier, urgency).        has(courier, suspicious_link).
has(bank, claims_bank).         has(bank, threat).            has(bank, asks_login).
has(bank, asks_card_details).   has(bank, suspicious_link).
has(safe_call, claims_bank).    has(safe_call, threat).       has(safe_call, urgency).
has(safe_call, asks_money_transfer).                          has(safe_call, asks_safe_account).
has(mum, claims_family).        has(mum, new_number).         has(mum, asks_money_transfer).
has(mum, urgency).              has(mum, secrecy).
has(olx_buyer, claims_marketplace).  has(olx_buyer, offers_money_via_link).  has(olx_buyer, suspicious_link).
has(police, claims_authority).  has(police, threat).          has(police, urgency).
has(police, asks_payment_via_link).                           has(police, suspicious_link).
has(invest, guaranteed_returns). has(invest, famous_endorsement). has(invest, asks_money_transfer).
has(contest, prize_or_gift).    has(contest, urgency).
has(real_bank, claims_bank).
