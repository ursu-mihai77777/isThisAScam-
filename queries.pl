% QUERIES ON THE SCAM DETECTOR.   Run:  swipl queries.pl
:- consult(scam).

% show(Question, Answer, Goal): prints Answer for every way Goal can be proved.
show(Question, Answer, Goal) :-
    format("~n~w~n", [Question]),
    findall(Answer, Goal, L0), sort(L0, L),
    ( L == [] -> writeln('   false') ; forall(member(A, L), format("   ~q~n", [A])) ).

run :-
    show('Q1. Risk level of every example',      M-L,  (example(M, _), verdict(M, L))),
    show('Q2. Which scam pattern each matches',   M-T,  scam(M, T)),
    show('Q3. Why is the courier SMS a scam?',    P,    why(courier, _, P)),
    show('Q4. Messages with a critical sign',     M-S,  (has(M, S), critical(S))),
    show('Q5. Is the real bank SMS a scam?',      T,    scam(real_bank, T)),
    show('Q6. Risk of the real bank SMS',         L,    verdict(real_bank, L)),
    show('Q7. Contest message (no pattern)',      L-N,  (verdict(contest, L), warning_count(contest, N))),
    show('Q8. What to do about "Hi Mum"',         Do,   (scam(mum, T), info(T, _, _, Do))),
    show('Q9. What-if: courier SMS without the payment link', L,
         (retract(has(courier, asks_payment_via_link)), verdict(courier, L),
          assertz(has(courier, asks_payment_via_link)))).

:- initialization((run, halt)).
