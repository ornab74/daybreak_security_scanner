# Ideas: a research handbook for evidence memory and autonomous application testing

## Contents

- [Purpose and status](#purpose-and-status)
- [Notation](#shared-notation-and-interpretation)
- [Twenty foundations: F01–F20](#foundations)
- [Twenty advanced extensions: A21–A40](#advanced)
- [One hundred fifty research concepts: R001–R150](#research)
- [Architecture, evaluation, roadmap, and worked example](#implementation)

## Purpose and status

This handbook expands the complete three-stage idea collection: twenty foundational concepts, twenty advanced extensions, and one hundred fifty further research concepts. There are **190 individually identified ideas**. The first collection uses identifiers F01–F20; the second retains its original numbers as A21–A40; the research collection uses R001–R150. These identifiers distinguish related proposals that intentionally examine the same problem from different directions.

The objective is an application-testing system that remembers responsibly, chooses useful experiments, preserves the difference between a hypothesis and an observation, and makes its work reproducible. Its ambition should be measured by better decisions per unit of time, not by longer reports, more agents, or more impressive vocabulary. A useful system can explain why an experiment was selected, which assumptions it required, what actually executed, what the controls established, and which questions remain unanswered.

Everything here is a **proposal or research direction**. Equations describe intended models, constraints, or evaluation objectives; they are not experimental results, guarantees, or claims that the corresponding capabilities already exist. Some concepts are practical engineering work. Others require substantial research before they deserve implementation. Mathematical language should sharpen a testable question rather than disguise an undefined mechanism. These ideas do not establish scientific novelty; an originality claim would require a separate literature review.

The scope is authorized application behavior, permission boundaries, evidence handling, and isolated test orchestration. Experiments should use synthetic resources and approved environments. The handbook contains no engagement-specific findings, private reproductions, credentials, runtime databases, or claims about actual scanner outcomes.

## How to read the collection

Start with the foundational concepts to understand the proposed architecture. Read the advanced extensions as ways to make that architecture more precise. The research collection explores alternative models, stronger controls, and unusual combinations. Closely related entries are separate design lenses, not independent evidence that a mechanism works.

Each entry provides a mechanism, a mathematical or operational model, an experiment, and a limitation or acceptance condition. The proposed experiments are development evaluations of the scanner and its testing infrastructure. They are not instructions to treat arbitrary external systems as testing targets. A prototype can be evaluated on a small synthetic application long before it is suitable for a real engagement.

Use three maturity labels during implementation:

- **Designable:** a concrete schema, state transition, or user workflow can be specified immediately.
- **Experimental:** the mechanism needs comparison against a simpler baseline.
- **Exploratory:** the mathematical abstraction needs an operational definition before implementation.

Maturity is specific to a proposal, not a permanent rating. A simple implementation can be designable while a claimed benefit remains experimental. For example, storing provenance is straightforward; demonstrating that a particular provenance-ranking policy improves investigation quality requires controlled evaluation.

## Shared notation and interpretation

Let $h$ denote a hypothesis, $e$ an experiment, $o$ an observation, $c$ a claim, and $m$ a memory record. Let $a$ denote an actor, $r$ a resource, $s$ application state, and $z$ deployment conditions. A scope declaration is written $\sigma$. A versioned plan is $\pi$. The environment identity is $\epsilon$. A proof obligation is a particular question that must be answered before a particular conclusion is justified.

An evidence bundle is conceptually $B=(\pi,\epsilon,z,P,N,Q,O)$: plan, environment, conditions, positive control, negative control, probe, and observations. The notation does not imply that a bundle proves every security property. It only makes its components explicit.

Scores rank work. They do not transform assertions into facts. A confidence value needs a calibration procedure and a defined population before it can be interpreted probabilistically. A digest identifies retained content; it does not establish that an experiment was honest or that a security conclusion follows. Missing prerequisites produce an incomplete experiment, not a negative security finding.

The most important architectural separation is between **selecting work**, **executing work**, **interpreting observations**, and **publishing conclusions**. Different evidence and authority should govern each transition.

<a id="foundations"></a>

## Part I — Twenty foundational ideas

### F01. Evidence memory graph

Represent source locations, assumptions, experiments, controls, contradictions, and claims as different node types. Edges explain relationships such as “depends on,” “observed by,” and “contradicted by.” This makes retrieval answer a question about evidence structure instead of merely returning similar paragraphs.

A scheduling score could be $R(m,q)=w_sS(m,q)+w_pP(m)+w_fF(m)-w_dD(m)$, combining relevance, provenance completeness, freshness, and duplication. Weights require empirical tuning. Test the graph against text-only retrieval on synthetic investigations with deliberately misleading summaries. Success means fewer missing obligations and less repeated work. A highly connected claim is not necessarily true; copied assertions can create impressive graph structure without independent evidence.

### F02. Autonomous experiment loop

Use a controller that repeatedly identifies an unresolved obligation, proposes a bounded experiment, checks prerequisites, executes within an approved envelope, and records the outcome. Autonomy should describe who chooses the next permitted experiment, not permission to expand scope or ignore incomplete setup.

Select $e^*=\arg\max_e \mathbb{E}[\Delta I\mid e]/(T_e+\lambda C_e)$ only after admissibility checks pass. Information gain is an estimated scheduling benefit, not observed truth. Evaluate the controller against a fixed checklist using identical synthetic tasks and budgets. Include tasks where stopping is correct. Acceptance requires useful experiment selection, bounded resource use, preserved contradictions, and honest inconclusive outcomes when prerequisites cannot be satisfied.

### F03. Proof-gap retrieval

Make retrieval conditional on the obligation currently blocking a conclusion. A reachability question needs dispatch and execution evidence; an identity question needs object correspondence; an impact question needs measured effects. Similarity alone often returns the same attractive narrative repeatedly.

Define $\operatorname{priority}(o)=\operatorname{importance}(o)[1-\operatorname{coverage}(o)]$, where coverage is explicitly tied to retained evidence. Compare this approach with ordinary top-k search on cases containing abundant supporting prose but one missing negative control. A successful prototype retrieves the missing kind of evidence earlier. Coverage must not be inferred from how often an obligation is mentioned. The GUI should show why a record answers the selected question.

### F04. Dependency-aware memory invalidation

Attach observations to the code, configuration, data shape, and runtime features on which their interpretation depends. A changed dependency should trigger a specific revalidation task rather than deleting all previous knowledge or silently retaining stale certainty.

Use $\operatorname{stale}(m)=\mathbf{1}[\operatorname{deps}(m)\cap\Delta\neq\varnothing]$ as a conservative starting rule. Later versions may distinguish material changes from irrelevant edits, but uncertainty about materiality should remain visible. Evaluate by modifying policy checks, route definitions, and unrelated documentation in a synthetic repository. The system should invalidate affected conclusions while preserving historical observations. A missed dependency is the main failure mode, so dependency coverage itself needs review and versioning.

### F05. Negative-result memory

Retain unsuccessful experiments with their exact conditions, controls, and reason for interpretation. “The probe was denied after controls passed” is different from “the service failed to start.” Both records are useful, but they support different future decisions.

Suppress repetition only when relevant conditions match: $\operatorname{suppress}(e)=\mathbf{1}[A_e=A_{\text{previous}}]$, using a declared equivalence relation rather than literal narrative similarity. Test the policy with near-duplicate experiments that differ in one important flag or membership relationship. It should prevent genuinely redundant work while reopening changed conditions. Never generalize one unsuccessful experiment into impossibility. An incomplete negative record should reduce scheduling certainty, not close the hypothesis.

### F06. Contradiction-first retrieval

Provide the strongest relevant contradiction before presenting a supporting summary. The purpose is to make falsification inexpensive and prevent agents from building elaborate explanations on assumptions already challenged elsewhere.

A challenge score might be $C(h)=\sum_i r_i\mathbf{1}[o_i\text{ conflicts with }h]$, where reliability weights describe collection quality and independence. They must not simply reflect reviewer enthusiasm. Evaluate whether early contradiction exposure changes experiment selection and reduces unsupported report statements. Include apparent contradictions caused by different versions, because the system must investigate compatibility before choosing a winner. Success means better reconciliation, not indiscriminate rejection of hypotheses whenever any opposing text exists.

### F07. Independent-review memory lanes

Track observations separately from interpretations copied between agents. Every derived summary should point back to the records that influenced it. Otherwise a single mistaken observation can return through several agents and look like independent corroboration.

Count independent collection roots using $N_{\mathrm{ind}}=|\{\operatorname{origin}(o_i)\}|$, with origin defined by execution and collection path rather than author name alone. Evaluate with a seeded error deliberately repeated through multiple summaries. The memory system should retain the useful discussion while refusing to count it as new experimental support. Independent reviewers can still share assumptions, so independence should be represented by dimensions, not reduced to a single checkbox.

### F08. Mechanism-based duplicate memory

Compare reports by root cause, affected boundary, resource type, prerequisites, and observable effect. Similar titles can describe different defects, while very different narratives can describe the same underlying authorization decision.

Use $D(a,b)=\sum_k w_k\operatorname{sim}(a_k,b_k)$ to suggest a duplicate review. Keep the compared attributes visible so a reviewer can disagree with the match. Evaluate against synthetic pairs that share endpoints but differ in mechanism, and pairs with different routes but the same root cause. A suggestion should link evidence rather than merge it automatically. Search coverage remains limited to records the system can access; inaccessible disclosure history must remain an explicit unknown.

### F09. Obligation-preserving compression

Compress repeated explanation while retaining the evidence needed to assess each conclusion. Mandatory content includes failed controls, contradictions, assumptions, source identity, and the exact reason a result remains inconclusive.

Choose a compact packet $M'$ subject to $\operatorname{obligations}(M')=\operatorname{obligations}(M)$. This equality concerns represented obligations, not equivalent prose length. Test compression by asking independent reviewers to reconstruct decisions from the original and compressed packets. Measure missing premises and changed conclusions. If a required artifact cannot fit within a context budget, report the limitation instead of dropping it silently. A shorter packet is successful only when it preserves the reviewer’s ability to challenge the claim.

### F10. Engagement-scoped memory

Apply access and engagement restrictions before similarity search. A record’s semantic relevance never creates permission to retrieve it. Keep reusable sanitized abstractions distinct from engagement-specific observations.

Define $M_{\mathrm{eligible}}=\{m:\operatorname{scope}(m)\in\operatorname{allowed}(q)\}$ and rank only within that set. Test with intentionally similar records assigned to different synthetic engagements. Unauthorized records should not influence results, summaries, counts, or explanations. Cross-engagement reuse should require an explicitly approved abstraction with its own provenance and handling rules. The difficult engineering question is indirect leakage through derived summaries, so scope labels need to propagate through transformations rather than attaching only to original documents.

### F11. Measured memory usefulness

Measure whether a retrieved record changed a useful decision: avoiding repeated setup, selecting a discriminating control, or exposing an unsupported premise. Retrieval frequency is a popularity metric, not evidence of usefulness.

One evaluation objective is $U(m)=D_m/(K_m+\lambda M_m)$, where $D_m$ is useful decisions supported, $K_m$ retrieval cost, and $M_m$ maintenance effort. Define usefulness before inspecting the outcome. Compare retrieval policies on matched synthetic tasks and retain cases where memory made performance worse. Records that contain unpleasant but necessary contradictions may look inefficient by superficial metrics; evaluation must reward error prevention rather than only faster completion.

### F12. Dynamic test contracts

Generate a contract from the current application, source revision, selected hypothesis, and deployment assumptions. The contract describes what must be true for the eventual probe to have an interpretable meaning.

Require positive control $P$, negative control $N$, and resource identity check $S$, so $\operatorname{interpretable}(Q)=P\land N\land S$. These are typed obligations, not Boolean fields a model can satisfy by assertion. Evaluate generated contracts against deliberately incomplete hypotheses. The system should ask for missing roles, resources, or feature conditions instead of inventing them. A useful GUI presents the contract before execution and shows which observations actually discharged each obligation afterward.

### F13. Three-way outcome oracle

Use observed violation, matched rejection, and inconclusive as separate outcomes. Treating every non-success as rejection converts unavailable environments into apparent evidence that an application is secure.

Write $V(e)\in\{\mathrm{observed},\mathrm{rejected},\mathrm{inconclusive}\}$. Define the prerequisites for each transition before executing the test. Evaluate with failing startup, invalid credentials, mismatched resources, timeouts, and genuinely denied probes. The oracle should classify these differently even when several produce similar error messages. Rejection should be bounded to the tested hypothesis and conditions. When the available observations cannot distinguish denial from missing functionality, the correct result remains inconclusive.

### F14. Readiness dependency planner

Represent setup phases as a dependency graph: runtime availability, database startup, migrations, fixture creation, web readiness, and relevant route readiness. A running process alone does not establish that the tested application surface is usable.

Use $\operatorname{ready}(v)=\bigwedge_{u\in\operatorname{parents}(v)}\operatorname{passed}(u)$ for required dependencies. Test the planner with delayed services and endpoints that become available at different times. Record which readiness signal was used and why it is sufficient for the next phase. Avoid one universal health check: a static health response may bypass the framework, database, or dispatch code that the actual experiment needs.

### F15. Runtime-to-source matching

Record the code identity of the actual application process separately from the reviewed checkout. A packaged image, installed plugin, or generated component can differ from the source visible to the agent.

Track $P_{\mathrm{match}}=D_{\mathrm{verified}}/D_{\mathrm{identified}}$, where the denominator contains relevant execution dependencies. This ratio describes checked correspondence, not a probability that the whole deployment matches. Test with packages containing a small relevant change and many irrelevant differences. The system should expose material mismatches without pretending that identical version labels establish identity. Preserve immutable runtime references and exact checked paths so later reviewers can reproduce the comparison.

### F16. Counterexample-generated controls

Generate nearby situations in which the hypothesis should not hold. A good control distinguishes the proposed mechanism from plausible alternatives such as wrong credentials, missing routes, or a fixture that never existed.

Select experiments by the number of competing explanations they distinguish: $e^*=\arg\max_e|\operatorname{distinguished}(e)|$, subject to cost and scope constraints. Evaluate against synthetic findings with intentionally ambiguous failure causes. Require controls to exercise the relevant original application boundary. A control on a different resource or unrelated route can be useful diagnostically, but it cannot automatically establish that the tested probe’s setup was valid.

### F17. Immutable experiment lineage

Assign an identity to the reviewed plan, inputs, source revision, and runtime identity. Every modification creates a child experiment with an explanation of what changed and why.

Conceptually, $\operatorname{ID}(e)=H(\pi,\text{inputs},\text{source},\epsilon)$ identifies retained experiment content using an established digest implementation. Identity is not proof of correctness. Evaluate lineage by interrupting an investigation, modifying a fixture, and asking a reviewer to reconstruct both versions. Preserve complete plan snapshots, not just hashes of deleted files. The system should clearly distinguish observations collected before a revision from those collected afterward.

### F18. Diversity-aware agent scheduling

Schedule agents across distinct unresolved mechanisms and surfaces instead of sending many agents toward equivalent questions. Diversity should reflect differences in assumptions, paths, and obligations rather than different role names.

A portfolio objective is $\max_A\sum_{e\in A}v(e)-\lambda\sum_{i<j}\operatorname{overlap}(e_i,e_j)$. Begin with a simple greedy policy using declared overlap; do not claim optimality. Compare it with round-robin and single-priority scheduling under equal budgets. Measure unique useful observations and missed important obligations. Too much diversity can fragment an investigation, so preserve capacity for independent verification of promising results.

### F19. Evidence-based severity gate

Separate observing unexpected behavior from establishing its consequence, reachability, affected scope, and severity. An access-control observation does not automatically prove every impact an agent can imagine.

Require $G_{\mathrm{report}}=G_{\mathrm{reproduction}}\land G_{\mathrm{impact}}\land G_{\mathrm{scope}}\land G_{\mathrm{severity}}$. Each gate needs retained evidence and a documented interpretation. Evaluate report generation against cases with real but limited effects, uncertain deployment exposure, and unsupported consequence chains. The system should preserve useful observations while withholding stronger classifications. Severity remains a reviewed conclusion under the relevant program’s rules, not a reward for scanner activity or agreement among models.

### F20. Control-preserving PoC minimization

After a controlled observation, simplify the reproduction while retaining the conditions needed to interpret it. Removing setup can accidentally remove the very boundary the experiment claims to test.

Seek $p^*=\arg\min_p\operatorname{complexity}(p)$ subject to repeatable observation, passing controls, and stable resource identity. Define complexity using meaningful dimensions such as required services, actions, and fixtures. Test reduction on synthetic reproductions with deliberately irrelevant setup. Preserve the complete original experiment and the reduction history. A shorter script that depends on hidden state is worse than a longer reproduction whose prerequisites can be reconstructed.

<a id="advanced"></a>

## Part II — Twenty advanced extensions

### A21. Causal boundary experiments

Model an access outcome as $Y=f(A,R,C,S)$: actor, resource, configuration, and application state. Design interventions that change one meaningful factor while keeping the others controlled.

For an actor substitution, compare $\Delta_A=Y(\operatorname{do}(A=a_1))-Y(\operatorname{do}(A=a_0))$. This notation requires a concrete definition of the measured outcome. It does not make an observational comparison causal by itself. Evaluate using synthetic applications where routing or fixture differences can mimic permission failures. Accept the design when reviewers can identify exactly what changed, what remained stable, and which alternative explanations the intervention excluded.

### A22. Relational authorization testing

Express expectations between executions, not just within one response. Two actors may reference the same object through different routes while the intended policy requires different outcomes.

Specify $\operatorname{allow}(a_1,r)=1$ and $\operatorname{allow}(a_2,r)=0$, then compare delivered objects and effects. Include resource identity, state, and timing in the relation. Evaluate with cases where status codes agree but delivered content differs, or where identical content comes from different objects. The benefit is a stronger definition of what the test means. The limitation is that a mistaken relational specification can generate convincing but irrelevant comparisons.

### A23. Environment-transfer certificates

Attach a prerequisite vector $z$ to each reproduction: runtime revision, configuration, license, storage mode, membership arrangement, and relevant services. Describe which prerequisites have been verified in a second environment.

Treat transfer as unresolved whenever $\operatorname{required}(z_1)\nsubseteq\operatorname{verified}(z_2)$. A certificate should list checked correspondence and remaining gaps, not issue a universal equivalence stamp. Evaluate by moving a synthetic test between deliberately different deployments. Success means preventing unjustified generalization while allowing clearly bounded reuse. Some environmental properties are difficult to observe, so the certificate must support unknown values rather than forcing a complete-looking answer.

### A24. Dependency-intersection memory refresh

Prioritize revalidation using both changed dependencies and their importance to the conclusion. A policy edit and a comment edit should not necessarily receive the same urgency.

Use $I(m,\Delta)=\sum_{d\in\operatorname{deps}(m)\cap\Delta}w_d$ as a transparent ranking model. Derive weights from declared roles in the evidence chain, then evaluate them empirically. Seed synthetic changes that alter authorization, routing, or deployment assumptions. Compare missed stale conclusions and unnecessary reruns against conservative invalidation of everything. The main risk is false precision: weights should explain scheduling choices without concealing uncertainty about whether a dependency inventory is complete.

### A25. Evidence contamination tracking

Label observations and summaries according to influences that matter to interpretation: prior model conclusions, modified harnesses, shared fixtures, or external assumptions. Propagate these labels through derived records.

A simple rule is $T(v)=T_{\mathrm{local}}(v)\cup\bigcup_{u\rightarrow v}T(u)$. The labels describe influence, not moral quality or automatic invalidity. Evaluate with a planted incorrect interpretation that spreads through agent summaries. Reviewers should still be able to find the original observation and recognize the shared dependency. Avoid letting contamination labels become permanent dismissal tags; a carefully documented transformation can be legitimate while still requiring different evidential treatment.

### A26. Multi-fidelity experiment ladders

Organize investigations into increasingly expensive stages: source inspection, synthetic harnesses, original-component tests, and complete application tests. Each stage should answer a specific question before the next is considered.

Advance when estimated information benefit justifies cost, $\mathbb{E}[\Delta I_k]>\lambda C_k$, and admission conditions pass. Evaluate the ladder against always running full applications and always stopping at static analysis. Include hypotheses that cheap tests cannot distinguish. Earlier stages narrow uncertainty but cannot inherit the evidential strength of later stages. A good controller occasionally skips a cheap stage when it would add little information, while recording the reason.

### A27. Boundary-graph exploration

Represent entry points, policy decisions, services, and resources as a directed graph. Focus investigation on transitions where identity, authority, or object ownership changes.

Rank paths using $S(p)=\sum_{e\in p}w_e[1-\operatorname{coverage}(e)]$. Coverage must describe relevant observations rather than files merely opened. Evaluate with synthetic applications containing well-documented central routes and poorly tested alternate transitions. Measure whether the scheduler discovers useful questions outside the most frequently discussed paths. Graph extraction can miss dynamic dispatch and implicit policy behavior, so unexplored graph structure must remain distinguishable from demonstrated application coverage.

### A28. Resource-identity certificates

Prove that controls and probes concern the same resource using several independent attributes: object identifier, owner, storage reference, and synthetic content identity. Matching response size is not sufficient.

Require $\operatorname{same}(r_1,r_2)=\bigwedge_{k\in K_{\mathrm{required}}}(r_{1k}=r_{2k})$. Choose required attributes according to the application’s object model. Evaluate with aliases, copied fixtures, redirects, and similarly named objects. A useful certificate follows identity through the relevant layers and reports uncertainty when a mapping cannot be checked. Avoid collecting unrelated real content merely to establish identity; synthetic distinguishable resources should be sufficient for development and controlled testing.

### A29. Temporal authorization contracts

Define what the application promises before, during, and after permission changes. A revocation may have a documented propagation interval, while another operation may require immediate enforcement.

Express a particular expectation as $t_{\mathrm{request}}>t_{\mathrm{effective}}\Rightarrow\operatorname{access}(a,r)=0$. Record how effective time was established rather than assuming it equals the first update request. Evaluate with synthetic role changes, background jobs, and caches. The goal is to distinguish a violated temporal guarantee from expected consistency behavior. A test that lacks reliable event ordering should report an unresolved timing question instead of declaring a race-condition finding.

### A30. Deterministic concurrency replay

Record application-level synchronization points and relevant event ordering. Replay selected schedules that preserve required dependencies while varying interactions between concurrent operations.

Represent required orderings as $E_i\prec E_j$ and retain the observed trace. Use supported application instrumentation or existing testing facilities rather than claiming universal control over execution. Evaluate whether an intermittent synthetic failure can be reproduced with the same meaningful ordering. Instrumentation can alter timing and hide or create behavior, so compare instrumented and minimally observed runs. A replay demonstrates behavior under a recorded schedule, not completeness over all possible schedules.

### A31. Reset-equivalence checking

Define a security-relevant projection of starting state: accounts, memberships, fixtures, flags, queues, caches, and relevant ownership relationships. A reset is adequate when this projection matches the declared baseline.

Require $d(S_{\mathrm{reset}},S_{\mathrm{baseline}})=0$ over the selected attributes. The projection must be visible so omitted state is not mistaken for verified equivalence. Evaluate by deliberately leaving residual membership, cached content, and queued work between experiments. The checker should prevent contaminated follow-up tests. Exact byte equality of every environment artifact is usually unnecessary; the research problem is identifying which differences can change the meaning of the next experiment.

### A32. Flakiness decomposition

Separate outcome variation associated with controlled environment conditions from residual variation within those conditions. This helps distinguish unstable application behavior from a poorly controlled experiment.

Use $\operatorname{Var}(Y)=\operatorname{Var}(\mathbb{E}[Y\mid Z])+\mathbb{E}[\operatorname{Var}(Y\mid Z)]$, where $Z$ contains measured conditions. The identity organizes analysis; it does not identify causes without an appropriate design. Evaluate repeated synthetic experiments with controlled timing and resource variation. Report trial dependence and missing measurements. A high reproduction percentage should not conceal intermittent failed controls, while low reproduction frequency can still justify investigation when a valid trace is retained.

### A33. Oracle-sensitivity audits

Test the tester by introducing controlled experimental mistakes: absent fixtures, wrong identities, unavailable routes, incomplete readiness, and deliberately mismatched resources. A trustworthy oracle should recognize that these experiments cannot support the intended conclusion.

Measure sensitivity as detected invalid experiments divided by introduced invalid experiments. Also measure false alarms on valid controls. Evaluate several oracle designs against the same challenge set. A system that reports success after its evidence has been invalidated needs repair before further autonomous use. These challenge runs are evaluations of the testing infrastructure, not observations about whether the original application contains a vulnerability.

### A34. Policy-to-test compilation

Translate documented application rules into typed actor–action–resource expectations. Retain the source and interpretation of each rule so generated tests can be reviewed rather than treated as authoritative policy.

Conceptually compile $P(a,x,r,z)$ into expected allow, expected deny, or unresolved interpretation. Evaluate against policy statements containing exceptions, inheritance, and configuration-dependent behavior. A useful compiler exposes ambiguity instead of inventing a clean rule. Compare generated obligations with independent human interpretations. Disagreement between documentation and implementation creates a review question; deciding which is defective requires application context and cannot be settled by a code-versus-prose vote.

### A35. Typed claim compilation

Convert free-form agent output into distinct types: hypothesis, prerequisite, observation, contradiction, identity assertion, and impact claim. Each type has different admission requirements and permitted downstream uses.

Promote a claim only when $\operatorname{requiredEvidence}(c)\subseteq\operatorname{verifiedEvidence}(c)$. Implement this as an explicit rule over retained records, not a model-generated confidence field. Evaluate with persuasive summaries that omit controls or overstate consequences. The compiler should retain useful hypotheses while preventing unsupported statements from reaching reports as facts. Type conversion rules themselves require versioning, because changing the rules can change which previously stored claims appear supported.

### A36. Two-timescale memory

Maintain short-lived working memory for setup details and unresolved questions, alongside durable records of carefully bounded mechanisms and observations. Different retention policies should reflect different purposes.

Allocate $B=B_{\mathrm{working}}+B_{\mathrm{durable}}$ and evaluate promotion using reproducibility, provenance, and demonstrated utility. Test whether the separation reduces repeated setup without turning temporary assumptions into lasting conclusions. Working records must remain recoverable when they explain a failed attempt. Durable memory should preserve conditions rather than stripping them to create memorable slogans. Promotion is a reviewed transformation with references, not an automatic reward for repeated retrieval.

### A37. Mechanism-level transfer learning

Reuse abstract testing questions such as ownership substitution, stale permissions, or inconsistent route enforcement. Regenerate fixtures, controls, and application-specific assertions for the new surface.

Estimate reuse value as setup effort saved minus the cost of assumption mismatch. Evaluate transfer across synthetic applications with similar mechanisms but different object models. A successful system transfers useful questions without importing unsupported answers. Keep the original application’s facts separate from the reusable abstraction. When adaptation requires extensive exceptions, starting from a fresh contract may be more reliable than forcing the new application into an old template.

### A38. Impact-obligation graphs

Represent an impact argument as a graph of individually testable obligations. A local behavior can support the first step without establishing all later consequences.

For a required chain, $\operatorname{supportedImpact}=\bigwedge_i\operatorname{verified}(o_i)$. Alternative paths should remain explicit instead of collapsing into an optimistic narrative. Evaluate report generation with examples where the first observation is valid but an assumed downstream capability is absent. The system should preserve the local result while narrowing the impact statement. Use synthetic demonstrations where practical; do not collect unrelated real data to make a report sound more consequential.

### A39. Contextual autonomy budgets

Give the controller separate limits for elapsed time, process admission, memory, output, experiment count, and unresolved assumptions. A budget is meaningful only when its enforcement or measurement is explicit.

Admit an experiment when $c_j(e)\leq B_j$ for every required dimension and the relevant controls are available. Evaluate with runtimes that lack particular enforcement features. The controller should reduce its permitted actions or expose the limitation rather than pretending a requested setting is enforced. Budget exhaustion is an operational outcome, not evidence for or against the application hypothesis. Preserve useful partial observations without manufacturing a completed experiment.

### A40. Reproducibility tournaments

Ask independent harness implementations to examine the same bounded hypothesis using different fixture construction or observation paths. Compare their assumptions before comparing their outcomes.

Agreement is interpretable only when all controls pass and relevant conditions match. Evaluate with both shared mistakes and genuinely independent implementations. The purpose is to expose hidden assumptions and collection defects, not to decide truth by majority vote. When harnesses disagree, generate a small experiment that distinguishes their explanations. Preserve unsuccessful attempts and implementation differences so the tournament produces reusable testing knowledge rather than a leaderboard of confident agents.

<a id="research"></a>

## Part III — One hundred fifty research concepts

### R001. Conditional evidence geometry

Represent a claim’s applicability as a region $V(c)$ inside deployment-condition space. Each observation constrains a particular region rather than establishing an unrestricted statement. Start with explicit categorical dimensions before considering more elaborate geometry.

Evaluate on synthetic deployments where one feature flag changes behavior while version labels remain identical. The system should show tested regions, gaps, and incompatible conditions. The main danger is drawing smooth boundaries through sparse observations. A visually continuous region must not imply that untested intermediate configurations were evaluated. This concept extends F04 and A23 by making conditional applicability a first-class navigable object.

### R002. Local-to-global memory consistency

Treat individual observations as local statements about particular conditions. A combined conclusion is permitted only when the local statements agree on their overlapping assumptions and resource identities.

An operational rule is $\operatorname{merge}(o_1,o_2)$ only if $\operatorname{compatible}(A_1,A_2)$ and shared assertions agree. Evaluate with records that look contradictory because they concern different configurations, then with genuinely conflicting observations under matching conditions. The system should separate these cases. This is an application of consistency checking, not a claim that a mathematical abstraction automatically certifies security. Missing overlap information should block the combined conclusion.

### R003. Contradiction-tolerant reasoning

Use four evidential states: supported, contradicted, both, and unresolved. This preserves conflict without allowing one contradictory record to invalidate every unrelated conclusion in the investigation.

Prototype the state model with explicit inference rules over typed records. Seed a benchmark with an incorrect observation that is later challenged but not yet resolved. The system should retain both records and identify the exact affected claims. A “both” state should create a reconciliation task, not be averaged into medium confidence. Evaluate whether reviewers can distinguish an unresolved contradiction from a weakly supported hypothesis.

### R004. Evidence transport maps

Define a mapping between the object models and prerequisites of two applications before transferring a testing template. The mapping may relate ownership concepts, lifecycle states, or policy actions, but it cannot transport a runtime conclusion.

Write $T:h_A\mapsto(h_B,A_B,Q_B)$, producing a new hypothesis, assumptions, and test questions. Evaluate on applications with superficially similar roles but different permission semantics. A useful mapping highlights non-corresponding concepts instead of hiding them. Store failed transfer attempts as evidence about template limits. This prevents reusable knowledge from becoming an unexamined source of cross-application assumptions.

### R005. Round-trip consistency checks

Move a mechanism description through several representations and compare it with the original. For example, transform source evidence into a structured hypothesis, a test contract, and a reviewer summary.

If $T_3T_2T_1(c)\neq c$ on required semantic fields, inspect what was lost or introduced. Evaluate using intentionally ambiguous actor and resource descriptions. Compare meaning, not prose identity. A round trip that preserves a mistaken original claim is still mistaken; the check detects transformation distortion rather than application truth. Its practical value is making summarization errors and silently expanded impact statements visible.

### R006. Configuration curvature

Measure whether configuration changes interact instead of acting independently. Use $\Delta_{ij}Y=Y_{11}-Y_{10}-Y_{01}+Y_{00}$ for a defined numerical or categorical outcome encoding.

Evaluate combinations of a small number of legitimate deployment settings in an isolated synthetic application. Nonzero interaction identifies combinations deserving dedicated tests; it does not establish a vulnerability. Preserve the actual observations behind the estimate. Sparse sampling can exaggerate apparent structure, so avoid interpolating an entire configuration landscape from a few corners. Begin with interpretable factors and compare against a simpler interaction table.

### R007. Experiment commutators

Compare applying two legitimate state transitions in opposite orders. The conceptual commutator $[A,B](S)$ captures a difference between $A(B(S))$ and $B(A(S))$ under a declared state projection.

Evaluate transitions such as membership change and resource transfer in a synthetic application. Some operations are intentionally order-dependent; a difference becomes interesting only relative to the documented contract. Retain intermediate states and successful controls. The research benefit is a systematic way to generate temporal questions. The main failure mode is treating all noncommuting business operations as defects.

### R008. Authorization tomography

Infer a bounded effective permission matrix from strategically chosen controlled requests. Maintain competing models of the boundary and choose observations that discriminate between them.

Let $M_{ar}$ describe observed access for actor class $a$ and resource class $r$, with unknown entries retained explicitly. Evaluate against a small application whose intended matrix is independently available. Measure useful distinctions per request and errors caused by overgeneralization. A reconstructed matrix describes tested behavior, not every future application state. The model should expose where inheritance, lifecycle, or configuration introduces additional dimensions.

### R009. Semantic distance for memory

Replace text-only similarity with a distance based on policy semantics, lifecycle state, ownership, and deployment conditions. One model is $d=\alpha d_{\mathrm{policy}}+\beta d_{\mathrm{state}}+\gamma d_{\mathrm{deployment}}$.

Evaluate retrieval using paraphrases of different mechanisms and differently worded records of the same mechanism. Make component distances explainable to reviewers. The system should not hide relevant contradictions merely because their wording is dissimilar. Weights are an empirical design choice, not an objective measure of security resemblance. Compare against a transparent keyword baseline before adding more complicated representations.

### R010. Causal memory distillation

Retain a compact collection of experiments that distinguishes plausible explanations, rather than a collection selected only for narrative coverage. An experiment earns retention value by excluding alternatives or exposing an important unresolved condition.

Prototype selection over a fixed set of synthetic hypotheses and recorded outcomes. Compare reviewer decisions using the full history and distilled history. Preserve references to omitted experiments and their conditions. Distillation fails when it keeps only successful reproductions and removes inconvenient setup or negative results. The desired product is a smaller decision-complete history, not an attractive retrospective story.

### R011. Bitemporal evidence records

Store two timelines: when something occurred in the application and when the investigation learned about it. This allows reconstruction of both the application history and the knowledge available at a decision point.

Represent a record with event interval and knowledge interval rather than one overloaded timestamp. Evaluate delayed log arrival, corrected observations, and imported historical evidence. A reviewer should be able to answer whether a decision was reasonable using information available then. Clock precision and synchronization remain separate uncertainties; timestamp formatting alone cannot establish reliable causal ordering.

### R012. Assumption-bearing claims

Store each claim as $(c,A,E)$: statement, required assumptions, and supporting evidence. Make the assumption set inspectable and versioned. A claim becomes inapplicable when a required assumption cannot be verified.

Evaluate by changing one deployment condition after a conclusion has been recorded. The system should preserve the historical conclusion while reopening its current applicability. Avoid treating an incomplete assumption inventory as a complete contract. This design works best when reviewers can add missing assumptions without rewriting or deleting the original observation that prompted the claim.

### R013. Evidence derivatives

Estimate how much a working conclusion changes when one controlled condition changes. A local sensitivity measure is $D_i(c)=\Delta\operatorname{support}(c)/\Delta x_i$, with support defined operationally.

Evaluate repetitions across small, meaningful changes to fixtures or configuration. High sensitivity identifies fragile explanations or narrow applicability, not necessarily bad evidence. Categorical factors need contrasts rather than pretending they are continuous quantities. Report the underlying paired observations alongside the score. The useful outcome is a prioritized robustness experiment, not a decorative derivative attached to an uncalibrated confidence number.

### R014. Dependency-weighted invalidation

Give revalidation priority to changed dependencies that play important roles in the evidence chain. A direct policy decision and an unrelated presentation helper should not automatically receive equal urgency.

Start with declared dependency roles and transparent weights. Evaluate against conservative rerunning of every experiment after every change. Measure missed stale conclusions, unnecessary execution, and reviewer effort. A low-weight change can still invalidate an observation, so the score schedules review rather than granting permanent validity. Keep an override that marks uncertain dependency coverage as requiring broader revalidation.

### R015. Independent-origin accounting

Record the collection origin of each observation and propagate it through summaries, reports, and agent exchanges. Shared authorship is not the only dependency; shared fixtures, instrumentation, or interpretation can also reduce independence.

Evaluate a planted collection error propagated through several apparently independent reviewers. Count independent roots and identify common dependencies. The system should retain the discussion while refusing to treat repeated transmission as corroboration. Independence is question-specific: two observations may be independent for one claim and share a critical assumption for another. Preserve those dimensions instead of assigning one universal independence score.

### R016. Counterfactual memory deletion

Temporarily remove a record from a reconstructed reasoning context and observe which decisions change. This identifies evidence that has disproportionate influence over an investigation.

Define influence as the difference between decisions with and without the record, keeping the rest of the context fixed. Evaluate on synthetic histories containing both decisive controls and persuasive but irrelevant summaries. High influence should trigger inspection of provenance and necessity, not automatic distrust. Removing a genuinely decisive observation should change the conclusion. The experiment measures dependency and robustness of reasoning, not whether the observation itself is correct.

### R017. Minimal justification sets

Maintain small sets of evidence sufficient for particular bounded conclusions. Record alternative sets when several independent paths support the same statement.

Evaluate whether a reviewer can reconstruct each required premise from a proposed justification set. Remove one artifact at a time to identify hidden dependencies. Minimality is useful for review and context management, but it can be brittle: retaining only one narrow path may conceal contradictions or eliminate recovery options. Keep the full history separately. A concise justification is a navigational view over evidence, not permission to discard everything that challenges it.

### R018. Assumption intersection analysis

Before merging similar observations, compare their assumptions. Compute shared, conflicting, and unknown conditions rather than treating two narratives as equivalent because they mention the same component.

The overlap $A_1\cap A_2$ is useful only when assumption meanings are compatible. Evaluate with identical outcomes produced under different feature settings and with apparently conflicting outcomes caused by legitimate environmental differences. The system should explain what can be combined and what remains conditional. An empty recorded conflict set is not proof of compatibility when both records have incomplete condition inventories.

### R019. Conditional negative knowledge

Represent a rejected experiment as a bounded statement about tested conditions. Store the identity of the hypothesis, the conditions, the successful controls, and the observation that justified rejection.

Evaluate near-duplicate experiments with one changed prerequisite. The controller should skip equivalent work but reopen materially changed conditions. Compare this with a simple global blacklist of failed ideas. The main risk is excessive generalization from a single rejection; the opposite risk is refusing to reuse any negative result. Make the equivalence decision explicit and reviewable so both errors can be measured.

### R020. Memory reconstruction certificates

For each transformed or compressed record, retain enough references and transformation information to reconstruct its origin. A certificate should identify source records, selected fields, omitted material, and the transformation version.

Evaluate interrupted investigations and changed summarization policies. A reviewer should distinguish a missing source artifact from a harmless formatting change. Reconstruction does not require retaining every intermediate visual representation, but it does require preserving decision-relevant inputs. A list of digests without recoverable content is insufficient. This proposal turns memory maintenance into an auditable process rather than an opaque accumulation of summaries.

### R021. Typed uncertainty

Separate uncertainty about reachability, identity, authorization, environment, timing, and impact. Store an uncertainty vector rather than a single confidence label.

Different dimensions should select different experiments. Uncertain resource identity calls for correspondence checks; uncertain deployment applicability calls for environment inspection. Evaluate whether this representation improves experiment choice over a scalar ranking. The dimensions may interact, so the vector should not be interpreted as independent probabilities. A useful interface shows which uncertainty blocks the next decision and which observation would reduce it, without implying that all uncertainty can be numerically calibrated.

### R022. Inference activation barriers

Define explicit requirements for moving from hypothesis to observed behavior, from observed behavior to impact, and from impact to a report classification. Different transitions require different evidence.

Implement barriers as rules over retained artifacts, identities, and control outcomes. Evaluate with highly persuasive agent prose and incomplete experiments. The system should keep valuable hypotheses while refusing unsupported promotion. A barrier is only as good as its specification; overly rigid requirements can block legitimate findings, while weak requirements can create false confidence. Preserve rejected transitions and their reasons so the rules can be evaluated.

### R023. Permission lattices for retrieval

Combine engagement, role, purpose, and data-handling permissions before retrieval. The allowed set should be the intersection of applicable restrictions, not whichever permission appears most convenient.

Evaluate direct retrieval and indirect influence through summaries, indexes, and cached context. A record outside the allowed set must not affect returned facts or supposedly sanitized explanations unless an approved abstraction exists. Keep restriction meanings understandable rather than hiding them behind a mathematical diagram. The important acceptance criterion is observable non-disclosure across synthetic boundaries, including derived records and aggregate metadata.

### R024. Temporal admissibility

Separate the historical correctness of an observation from its suitability for a current decision. An old reproduction can remain accurate history even when a version change makes it inapplicable.

Assign validity conditions and review intervals according to dependencies, not arbitrary expiration alone. Evaluate updated policies, changed licenses, and expired deployment assumptions. Queries should distinguish “historically observed,” “currently applicable,” and “needs revalidation.” Automatic expiration must not erase useful evidence. Conversely, a recent timestamp cannot make an observation applicable when its source or environmental conditions already differ from the current task.

### R025. Atomic evidence bundles

Write related plan, control, identity, and result records as one logical completion unit. Readers should never mistake a partially written experiment for a fully interpreted result.

Prototype a completion marker that becomes visible only after required artifacts are durable. Interrupt writes at several stages and inspect what the GUI and agents can retrieve. Partial observations should remain accessible as partial observations, with clear missing components. Atomic completion is different from claiming every artifact was collected correctly. The mechanism protects consistency of storage and presentation while leaving evidential interpretation open to review.

### R026. Memory snapshot isolation

Give an investigation a stable view of the evidence records it used. Concurrent updates should create an explicit new view rather than silently changing the premises of an active reasoning step.

Evaluate two agents reviewing the same hypothesis while one record is corrected. Both should be able to explain which version they read. Permit deliberate refresh at defined decision boundaries. A stable snapshot can become stale, so the controller needs notifications of relevant changes without rewriting its historical context. The result is reproducible reasoning over evolving evidence, not permanent freezing of the investigation.

### R027. Experiment serializability

Identify tests whose state changes interfere and prevent unsafe parallel execution. Two experiments may be independent by source location yet conflict through shared memberships, caches, queues, or fixtures.

Describe read and write sets over security-relevant state, then schedule conflicting experiments conservatively. Evaluate parallel execution against isolated serial baselines. Measure unexpected outcome changes and lost throughput. State footprints may be incomplete, especially for background work, so include a way to require stronger isolation when uncertainty is high. A concurrency optimization is acceptable only if its assumptions are visible and its equivalence checks pass.

### R028. Multiple evidence views

Offer synchronized projections of raw observations, structured results, assumptions, and conclusions. Each view should retain links to the underlying records and clearly state what was omitted.

Evaluate whether independent reviewers reach the same bounded interpretation from different views and can locate disagreements quickly. A concise table may be excellent for comparison but inadequate for inspecting a subtle control failure. Preserve the ability to return to original artifacts. The danger is allowing a convenient visualization to become an unofficial authority whose colors or layout imply stronger evidence than the records contain.

### R029. Interpretation divergence detection

Run independent parsers or reviewers over the same retained artifact and compare their extracted facts. Divergence identifies a review target rather than a result to average away.

Evaluate malformed outputs, ambiguous status messages, and multiple observations embedded in one log. Separate extraction disagreements from disagreements about implications. One parser may be correct, both may be wrong, or the artifact may be insufficient. Preserve raw data and parser versions. A successful system uses disagreement to request a more discriminating observation instead of choosing whichever interpretation supports the preferred hypothesis.

### R030. Fault-origin separation

Classify failures by probable origin: application behavior, environment, fixture, harness, instrumentation, orchestration, or interpretation. Retain uncertainty when available observations cannot identify the layer.

Evaluate a challenge suite with superficially similar errors produced at different layers. Compare the resulting next actions: repair setup, inspect the oracle, or investigate application behavior. Avoid forcing every failure into one category merely to keep the dashboard tidy. Multiple layers can contribute to the same outcome. The classification should guide diagnosis and prevent false conclusions while preserving enough detail to revise the attribution later.

### R031. Decision-boundary maps

Explore conditions near observed transitions between allowed and denied behavior. Store the tested points and the explanation for considering them comparable.

Represent the observed boundary as a set of contrasts, not an automatically smooth surface. Evaluate a small application with known policy changes across roles and resource states. The system should identify narrow applicability without inventing behavior between sampled configurations. This supports targeted robustness testing and clearer reports. A visually compelling map can still mislead when important dimensions are omitted, so every view needs an explicit statement of which conditions were held fixed.

### R032. Evidence diversity saturation

Reduce the marginal scheduling value of observations that share the same collection path and assumptions. Additional repetitions can improve reliability estimates but should not masquerade as independent mechanism verification.

One model is $v_{n+1}=v_1/(1+\rho n)$ for observations in a declared dependency family. Evaluate this against fixed-value scheduling on histories containing copied summaries and repeated identical runs. The decay factor is a scheduling choice requiring measurement. Preserve repeated executions when estimating flakiness; saturation should not suppress the repetitions needed for reliability analysis. Independence and repeatability answer different questions.

### R033. Explicit uncertainty growth

Track assumptions introduced during investigation as a form of unresolved dependency. Update $B_{t+1}=B_t+A_{\mathrm{new}}-A_{\mathrm{verified}}$, where counts can be weighted by decision relevance.

Evaluate agents that repeatedly repair a failing setup by adding assumptions. The controller should notice when the explanation becomes less grounded despite accumulating activity. Rising uncertainty should trigger a narrower experiment or a concrete prerequisite request. The budget must not punish honest discovery of previously hidden assumptions. Its purpose is to prevent unnoticed accumulation, not to reward simplistic descriptions that omit complexity.

### R034. Compression loss accounting

For every summary, record which obligation-bearing fields were retained, transformed, or omitted. A compression ratio alone says nothing about whether the result remains useful for review.

Define loss over required fields, $L=\sum_i w_i\mathbf{1}[\text{required field }i\text{ is unavailable}]$. Evaluate summaries using deliberately inconvenient controls and contradictions. Reject a packet when mandatory loss is nonzero, regardless of its readability score. Some information can remain accessible through references rather than inline text, but retrieval must actually work. A missing artifact cannot be repaired by retaining only its filename or a confident paraphrase.

### R035. Question-relative sufficiency

Evaluate evidence against a specific decision. The same observation can adequately establish object selection while leaving authorization, delivery, and impact unresolved.

Create an obligation table mapping question types to required evidence categories. Evaluate reviewers using records intentionally sufficient for one question but insufficient for another. The system should explain the boundary of support without dismissing useful partial results. Avoid turning the table into an inflexible universal checklist; applications can require different evidence. Version the interpretation rules and preserve the exact question being answered when a sufficiency judgment is recorded.

### R036. Auditable forgetting

Remove obsolete working material through a documented retention process while preserving records necessary to explain historical decisions. A deletion manifest records categories, reasons, and surviving references without reproducing sensitive content unnecessarily.

Evaluate whether a reviewer can still reconstruct why an old experiment was attempted after routine cleanup. Do not preferentially delete contradictions or unsuccessful attempts because they make a narrative less attractive. Retention policies need separate handling for legal, privacy, and operational requirements. The research question is how to reduce memory cost without destroying accountability or silently changing the apparent evidence history.

### R037. Structural novelty detection

Detect changes to the application’s policy and execution structure even when surrounding text remains familiar. New actor classes, resource relationships, alternate dispatch paths, or policy transitions deserve attention.

Compare structural change detection with text-diff ranking on synthetic revisions. Measure important changes found and noise introduced. The extracted structure should remain inspectable, including unresolved dynamic behavior. An inferred graph edge is a hypothesis about program structure until confirmed. This concept can improve regression selection, but it should not claim that a novel-looking structure is automatically vulnerable or that unchanged structure guarantees unchanged behavior.

### R038. Belief-change diagnostics

Measure how strongly a new observation changes the investigation’s working interpretation. Unexpectedly large movement identifies a dependency worth examining.

If a calibrated hypothesis distribution exists, compare $p_{t+1}(h)$ with $p_t(h)$; otherwise use explicit decision changes rather than invented probabilities. Evaluate histories containing decisive controls and irrelevant persuasive summaries. A large change may be entirely appropriate when decisive evidence arrives. The diagnostic should ask why the update occurred and whether its premises are sound. It is a tool for reviewing reasoning stability, not a demand that agents remain attached to earlier conclusions.

### R039. Reviewer calibration memory

Record predictions made before experiments and compare them with later controlled outcomes. Distinguish predictions about setup success, observed behavior, and impact applicability.

For genuinely probabilistic predictions, a proper scoring rule can evaluate calibration; categorical forecasts need a declared error analysis. Test whether using calibration history improves review allocation on held-out synthetic tasks. Do not equate confidence, seniority, or agreement with accuracy. A reviewer can be strong in one application family and weak in another, so retain context. Calibration should guide additional scrutiny rather than override contradictory runtime evidence.

### R040. Obligation-directed query planning

Translate the current proof gap into a retrieval plan specifying required record types, conditions, and maximum context size. Retrieve evidence for the decision rather than an undifferentiated discussion of the component.

Evaluate plans for reachability, resource identity, deployment compatibility, and impact questions. Compare them with ordinary similarity retrieval under equal token budgets. A useful planner can explain why each selected record matters and what required information remains absent. Avoid optimizing only retrieval precision: a narrowly precise packet that omits a necessary contradiction can still produce a bad decision.

### R041. Partial-order evidence frontiers

Compare hypotheses by completed obligations instead of forcing them into one scalar leaderboard. One candidate may have strong reproduction evidence but unknown impact; another may have clear potential impact but uncertain reachability.

Define $h_1\succeq h_2$ only when its relevant obligation state is at least as complete under comparable conditions. Evaluate whether retaining incomparable candidates improves scheduling decisions. The frontier should not grow without bound; use explicit review budgets and grouping. This model preserves important distinctions that aggregate scores hide, while leaving the final selection policy a separate, testable design choice.

### R042. Chronology consistency checks

Check whether an evidence narrative contains impossible or unsupported ordering. Examples include a claimed observation preceding fixture creation, or a test attributed to configuration established afterward.

Represent timing as intervals and partial order constraints when clocks are imprecise. Evaluate delayed logs, out-of-order ingestion, and corrected timestamps. The system should identify conflicts without pretending to know an exact global clock. A chronology warning is not proof that someone fabricated evidence; missing collection metadata may be the cause. Preserve the original timestamps and the transformations used to normalize them.

### R043. Missing-evidence cut sets

Identify small groups of unresolved obligations whose absence blocks a conclusion. Prioritize experiments that can close several important paths at once.

Use the claim-dependency graph to propose candidate blocking sets, then have the controller verify their meaning. Evaluate against a simple “most recent missing field” policy. The objective is better next-question selection, not a new general graph-solving algorithm. An incorrect graph can produce a misleading cut set, so retain the dependencies that generated the recommendation. Shared prerequisites should not cause unrelated claims to be merged.

### R044. Attribute-selective retrieval

Request only the evidence fields needed for the current obligation. A question about dispatch need not expose unrelated report prose, while an identity question needs precise correspondence data.

Evaluate selective retrieval against full-record retrieval for decision quality, context cost, and unnecessary disclosure. References to omitted fields must remain available when the reviewer’s question changes. The main risk is premature narrowing: an apparently irrelevant field may contain a decisive contradiction. Include a defined expansion path and an initial scan for mandatory caveats so field selection does not turn into accidental evidence filtering.

### R045. Mandatory counterargument budgets

Reserve context space for challenges, assumptions, and provenance instead of spending the entire window on supporting material. One budget model is $B=B_{\mathrm{support}}+B_{\mathrm{challenge}}+B_{\mathrm{provenance}}$.

Evaluate several allocations on tasks with abundant repetitive support and sparse decisive contradictions. Measure decision quality rather than simply the number of opposing sentences included. There may be no relevant contradiction in the accessible record; the system should say so instead of inventing one. Counterarguments should be evidence-linked and condition-compatible, not generic skeptical prose inserted to make a packet appear balanced.

### R046. Rebuildable memory indexes

Treat vector, keyword, and graph indexes as disposable projections of authoritative records. Rebuilding them should not change record identity, scope restrictions, or retained evidence.

Evaluate by deleting a synthetic index, reconstructing it, and comparing eligible records and retrieval behavior. Exact ranking equality may be unnecessary when indexing algorithms change, but authorization and provenance invariants must hold. Keep transformation versions and repair diagnostics. A fast index that becomes the only surviving copy of a crucial observation is an architectural failure. Recovery should be an ordinary supported workflow rather than an emergency manual reconstruction.

### R047. Deployment condition signatures

Describe an environment with non-secret facts relevant to interpretation: application identity, enabled features, storage mode, dependency versions, and policy configuration. Similar signatures help locate comparable experiments.

Define signature components explicitly and allow unknown values. Evaluate environments sharing version labels but differing in important conditions. Do not compress the signature into an unexplained similarity score that hides the mismatch. Avoid retaining credentials or unnecessary machine identifiers. This mechanism supports environment comparison, but correspondence remains a reviewed statement about selected properties rather than proof that two complete deployments are equivalent.

### R048. Adaptive experiment ancestry

Preserve each experiment revision as a child of a previous plan. Record the exact change, its rationale, the new identity, and which earlier observations remain usable.

Evaluate a sequence of setup repairs followed by a successful controlled run. A reviewer should distinguish the initial plan, intermediate failures, and actual executed harness. Do not overwrite a plan while retaining the original identity in the final receipt. Adaptive work is legitimate when it remains inspectable; the failure mode is losing the boundary between learning from an attempt and rewriting its historical record.

### R049. Memory utility ablation

Evaluate memory features by removing them in matched investigations. Compare repeated work, missed obligations, unsupported statements, and total execution cost.

Use fixed task sets and budgets, with held-out cases for tuning decisions. A feature that improves one benchmark can still harm unfamiliar application families. Report both gains and regressions. Avoid attributing every improvement to memory when model versions, instrumentation, or task difficulty also changed. The useful result is a causal development decision about a specific feature, not a broad claim that a larger memory system is inherently more capable.

### R050. Prediction-resistant memory promotion

Promote an observation into reusable mechanism knowledge only after testing predictions recorded before outcomes were known. This reduces the temptation to reinterpret every result as confirming the current story.

Require a timestamped prediction, conditions, expected distinguishing observation, and later evaluation. Compare promotion policies on histories with plausible retrospective explanations. Do not require every useful operational note to meet a research-level standard; temporary setup memory serves a different purpose. The distinction should be visible. Durable generalizations need stronger evidence than a convenient explanation attached after a single successful run.

### R051. Intervention algebra

Describe which controlled changes can be combined and which destroy the meaning of a comparison. Membership changes, resource transfers, and configuration updates may have dependencies or intentionally different semantics.

Specify preconditions and postconditions for each intervention. Evaluate compositions on a small application with independently documented state transitions. The resulting algebra is an application-specific testing vocabulary, not a universal model of business behavior. A failed composition may mean the proposed experiment is invalid rather than that the application is defective. Preserve that distinction when agents generate sequences autonomously.

### R052. Relational execution models

Model a pair of executions together, declaring which inputs are equal, which differ, and which observations should correspond. This makes the comparison itself reviewable.

A relation might hold resource identity and state fixed while varying actor authority. Evaluate alternate routes and equivalent resource references in a synthetic application. Record intended differences as well as expected equalities. If the two executions use incompatible state snapshots, the relation is not established. The model should expose that failure instead of computing a reassuring comparison score over incomparable responses.

### R053. Capability conservation

Compare concrete delivered capabilities with those authorized under the tested policy. Use $C_{\mathrm{delivered}}\subseteq C_{\mathrm{authorized}}$ as an explicit obligation, with capability meanings defined by the application.

Evaluate access, modification, and delegated operations using synthetic resources. A response containing an object identifier does not necessarily confer the ability to use the object, while a seemingly harmless response may have a meaningful side effect. Observe actual capabilities rather than appearances. This concept requires careful scope: measuring one capability does not establish every downstream consequence an attacker might hypothetically pursue.

### R054. Configuration phase diagrams

Map observed behavior across selected configuration dimensions. Mark tested points, supported applicability regions, transitions, and unknown areas.

Evaluate diagrams on small factorial deployments where the intended behavior is independently known. Compare whether reviewers recognize conditional findings more accurately than when reading one reproduction narrative. Avoid implying that the diagram covers omitted dimensions or untested combinations. A phase boundary may be intentional business behavior. Its value lies in directing precise follow-up experiments and communicating applicability, not in turning every transition into a security classification.

### R055. Boundary bifurcation discovery

Look for small, legitimate configuration changes that alter the tested access boundary. Preserve the neighboring configurations as a paired experiment with matching resource identity and controls.

Evaluate with settings that intentionally change visibility and settings whose interactions are less obvious. The system should ask whether the difference matches the documented policy. A minimal configuration contrast can make a conditional observation easier to explain and reproduce. It does not by itself establish severity or deployment prevalence. Retain the baseline because an isolated “interesting” configuration can otherwise conceal how unusual its prerequisites are.

### R056. Factorial interaction experiments

Vary a small set of meaningful factors systematically: actor class, route, lifecycle state, and deployment setting. Estimate whether an outcome depends on a combination rather than one factor.

For two binary factors, use an interaction contrast such as $\Delta_{AB}=Y_{11}-Y_{10}-Y_{01}+Y_{00}$. Evaluate only after defining the measured outcome and valid fixture combinations. Impossible business states should not enter the design merely to fill a table. Start with interpretable experiments; the objective is to identify useful interactions, not to maximize dimensionality or generate an unaffordable configuration explosion.

### R057. Sequential causal discrimination

Maintain several plausible explanations and choose the next experiment by their differing predictions. Update the explanation set only from interpretable observations.

Evaluate against fixed test sequences on synthetic cases with routing, identity, configuration, and authorization alternatives. Measure the number of experiments needed to isolate the supported explanation. Avoid prematurely discarding an explanation because its prerequisite was unavailable. A useful controller retains “not tested” separately from “contradicted.” The final output should explain which alternatives were excluded and which remain possible, even when the preferred hypothesis appears attractive.

### R058. Blocked-intervention accounting

Record tests that could not be attempted because of missing licenses, services, permissions, or supported runtime features. Connect each blocked intervention to the obligation it would have addressed.

Evaluate planning with deliberately unavailable prerequisites. The controller should select useful independent work while preserving the unresolved boundary. A blocked test is not an observed denial and should not count toward reproduction frequency. Avoid vague “environment problem” labels: specify the missing condition, why it matters, and the smallest legitimate change that would enable the experiment. Do not manufacture the prerequisite through an invalid substitute.

### R059. Production-valid witness construction

Create synthetic fixtures through original application services, constraints, and supported setup mechanisms. A useful witness must be reachable under the deployment conditions claimed by the experiment.

Evaluate against fixtures inserted through shortcuts that skip required lifecycle or ownership relationships. Compare whether the resulting observations remain interpretable. Diagnostic states can still be valuable, but label them separately from deployable reproductions. The acceptance criterion is not merely that a database row exists; it is that the actor, resource, and state arrangement correspond to the hypothesis and preserve the application boundary under test.

### R060. Witness robustness spectra

Vary harmless fixture details to determine whether an observation depends on an accidental name, payload shape, ordering, or resource content. Keep the hypothesized mechanism and required policy conditions fixed.

Record an observed robustness profile rather than one success rate stripped of context. Evaluate with synthetic cases deliberately sensitive to irrelevant fixture details. Fragility can reveal a harness problem or a narrower genuine mechanism; it should trigger explanation rather than automatic dismissal. Use distinguishable synthetic resources so content comparisons establish identity without requiring unrelated real data.

### R061. Failure-reason identity

Treat status codes and error strings as observations whose causes require interpretation. Identical visible failures can arise from missing routes, absent fixtures, invalid credentials, or actual policy enforcement.

Build controls that distinguish these mechanisms and evaluate them against intentionally ambiguous responses. A negative control is useful only when its failure reason is compatible with the question being asked. Avoid relying on internal error messages as unquestioned truth; they can be generic or misleading. Preserve the underlying route and resource readiness checks so a reviewer can assess whether the denial was meaningful.

### R062. Response decomposition

Separate content identity, status, headers, state transitions, and delayed side effects. Define which components matter to the hypothesis before executing the request.

An observation can be represented as $O=(\text{identity},\text{delivery},\text{state},\text{timing},\text{metadata})$. Evaluate examples where a successful status delivers the wrong object or an error response still changes state. The representation should help the oracle ask the right questions, not encourage collecting unlimited output. Preserve necessary evidence within a declared observability budget and keep sensitive unrelated information outside the experiment.

### R063. Reachable-state testing

Generate states through valid application transitions and retain the transition history. This distinguishes realistic witnesses from states created only by bypassing application invariants.

Evaluate a synthetic lifecycle where direct record insertion can produce impossible ownership or status combinations. The controller should identify the difference and label diagnostic states appropriately. Reachability can depend on historical versions or migrations, so “not reachable in a fresh installation” is not always sufficient. Record the relevant installation or upgrade path. Avoid claiming complete state-space coverage from a small collection of valid transitions.

### R064. Lifecycle-sensitive policies

Model authorization as $P(a,r,s)$, where lifecycle state changes the intended behavior. A resource can legitimately have different visibility before publication, after transfer, or during archival.

Evaluate documented transitions using paired controls and stable identity. The system should preserve whether an observation concerns a transient or stable state. Lifecycle labels must reflect actual application semantics rather than generic names imposed by the scanner. Unexpected behavior should lead to a precise question about the promised policy. A different response across lifecycle states is not inherently a defect.

### R065. Revocation interval analysis

Measure the start, completion, and observed effect of revocation. Compare requests with the application’s declared effective-time and consistency guarantees.

Use intervals when exact event ordering is unavailable. Evaluate delayed propagation and background processing in a controlled application. The test should distinguish a contract violation from a request that was legitimately authorized before revocation became effective. Do not convert clock ambiguity into a security conclusion. Preserve the observations necessary to revise the timing interpretation, including which service or state transition established the claimed completion point.

### R066. Queued-action authorization

Distinguish authority at submission, admission, and execution. Applications can intentionally choose different rules for delayed work, so the expected contract must be stated first.

Evaluate synthetic queued operations while changing memberships or ownership between phases. Observe which identity and resource state the original worker uses. A test should not assume that execution-time authorization is universally required, nor that submission-time authorization is universally sufficient. The useful result is a bounded comparison between documented semantics and actual behavior. Retain the job lifecycle and relevant state snapshots so the result is reproducible.

### R067. Authorization context tracing

Track the actor, namespace, resource, and policy subject reaching each relevant decision. Investigate transformations of context between dispatch and final resource use.

Evaluate a synthetic application with several legitimate delegation and lookup stages. The tracer should expose context changes without assuming every transformation is incorrect. Instrumentation must preserve original policy behavior and record its own influence. A missing trace segment creates an evidence gap, not permission to infer continuity. Compare traced and minimally observed outcomes to ensure the measurement process has not created the behavior being investigated.

### R068. Route equivalence classes

Group routes intended to expose the same operation under equivalent policy conditions. Declare the equivalence from application documentation or reviewed implementation evidence.

Evaluate equivalent routes with matching actors, resources, and deployment state. Differences become targeted follow-up questions. Some routes intentionally provide narrower or broader capabilities, so name similarity is insufficient for grouping. Preserve exceptions in the class definition. A successful prototype helps discover inconsistent enforcement while avoiding false comparisons between administrative, internal, and ordinary user interfaces that legitimately have different contracts.

### R069. Parser agreement experiments

Compare how application layers interpret actor, resource, and operation identity. The goal is agreement on meaning, not identical string processing.

Evaluate controlled resource references across successive parsers or dispatch layers using synthetic fixtures. Retain the identity each layer actually selects. A mismatch is a diagnostic observation until its effect on the intended policy is established. Avoid assuming that normalization must be uniform everywhere; some transformations are intentional. The experiment should explain why a difference matters to a concrete boundary rather than merely reporting that two parsers produce different text.

### R070. Upgrade-transition policy testing

Compare equivalent application versions reached by fresh installation and supported upgrade paths. Historical state, defaults, and migrations can affect authorization even when current code labels match.

Evaluate a small versioned application with documented migrations and synthetic accounts. Preserve installation lineage as part of environment identity. The system should report differences in relevant state and behavior rather than treating the fresh deployment as the sole reference. Upgrade testing can become expensive, so prioritize paths connected to changed policy dependencies. Do not claim coverage of every historical upgrade route from one successful migration.

### R071. Storage-view coherence

Check that metadata lookup, policy evaluation, storage selection, and delivered content refer to the same logical resource. Declare the correspondence between each layer rather than assuming a shared filename establishes identity.

An identity chain is $r_{\mathrm{lookup}}\sim r_{\mathrm{policy}}\sim r_{\mathrm{storage}}\sim r_{\mathrm{delivery}}$. Evaluate synthetic resources with similar names and different ownership. The system should identify an unverified mapping instead of treating a partial chain as complete. Storage instrumentation can expose implementation detail without proving delivery, so retain an end observation whenever the claim concerns what a requester actually received.

### R072. Cache lineage testing

Record which actor, resource, policy state, and configuration produced cached content. Compare later retrieval with the policy applicable to the later request.

Evaluate synthetic cache population followed by legitimate role or ownership changes. Observe whether the application intentionally binds cache entries to relevant context. Shared caches are not inherently incorrect; the test concerns the promised access behavior. Preserve cache state and invalidation events as prerequisites. A successful experiment distinguishes stale application content from stale measurement artifacts, such as a client reusing an old response without making a new request.

### R073. Differential redaction contracts

Specify which response fields should be present, absent, transformed, or aggregated for each authorized actor class. Compare structured meaning while controlling irrelevant ordering and presentation differences.

Let $F_a(r)$ be the fields intended for actor class $a$. Test whether observed fields respect that contract using synthetic values that are easy to distinguish. A field’s presence may be harmless while an indirect derived field reveals the same protected information, so review semantic relationships. Do not infer sensitivity from field names alone. Retain the policy source and the exact resource arrangement used by the comparison.

### R074. Revocation and cache restoration

Test whether restarting services, rehydrating caches, or restoring supported runtime state changes previously established revocation behavior. Preserve the complete lifecycle sequence.

Evaluate a synthetic application in which permissions are changed before a controlled restart. Distinguish restoration of intended durable state from accidental resurrection of obsolete access decisions. A difference needs interpretation against documented persistence semantics. Record reset and startup conditions because service readiness can mimic policy failure. The resulting reproduction should make timing and restored artifacts explicit rather than depending on a mysterious sequence of manual actions.

### R075. Stateful business-rule oracles

Derive expected outcomes from documented transitions and original application rules. Replace simplistic “response differs” detection with assertions about what the application promises in the current state.

Represent the oracle as $O(a,x,r,s,z)$ with explicit unknown results when rules are ambiguous. Evaluate it on synthetic business workflows containing intentional exceptions. Keep the oracle implementation separate from the application code being evaluated so it can be independently reviewed. Reusing the same faulty helper in both implementation and oracle can create agreement without correctness. Preserve the rule interpretation and its source.

### R076. Independent oracle disagreement

Compare policy evaluation, endpoint behavior, storage selection, and actual delivery as distinct observation channels. Their disagreement identifies a specific boundary requiring examination.

Evaluate synthetic cases where one channel is misleading or incomplete. Do not choose the majority interpretation automatically: several channels may share a common dependency. Record which question each channel can answer. A policy helper’s result can be useful even when the endpoint has additional gates, and a successful lookup does not establish requester access. The desired output is a discriminating next experiment, not an averaged confidence score.

### R077. Minimal distinguishing sequences

Find a short sequence of legitimate actions whose predicted outcomes differ between competing explanations. Preserve the prerequisites that make the sequence meaningful.

For models $H_1$ and $H_2$, seek a sequence $q$ with $H_1(q)\neq H_2(q)$ within the admitted application vocabulary. Use established testing methods on bounded application models rather than claiming a general synthesis breakthrough. Evaluate sequence length, interpretability, and robustness. A short sequence that relies on hidden initial state is not a good discriminator. Retain failed sequence attempts to clarify which assumptions were actually necessary.

### R078. Fixture distribution challenges

Construct several independent families of synthetic fixtures rather than reusing one convenient arrangement. Vary valid namespace shapes, memberships, resource relationships, and lifecycle histories.

Evaluate whether the proposed mechanism survives meaningful variation or depends on a hidden fixture assumption. Distinguish robustness from prevalence: a collection of synthetic fixtures is not a representative sample of real deployments unless that sampling claim is justified. Preserve which fixture family produced each observation. The controller should explain changed outcomes rather than treating any variation as either proof of a broader issue or automatic invalidation.

### R079. Dedicated falsification agents

Give a reviewer the explicit task of explaining an apparent result through setup, routing, identity, expected policy, or instrumentation effects. Provide the original observations and the candidate’s conditions.

Evaluate the reviewer on seeded valid findings and convincing false positives. Reward useful discriminating experiments and correct narrowing, not the number of hypotheses rejected. Falsification can become performative skepticism if it produces generic objections without testing them. Retain each alternative explanation and the observation that supports or excludes it. This creates an actionable challenge process rather than an adversarial debate scored by rhetoric.

### R080. Oracle mutation testing

Introduce controlled mistakes into synthetic experiments and measure whether the testing system recognizes them. Mutations can remove a prerequisite, mismatch a resource, or make a control fail.

Measure both invalid-experiment detection and incorrect rejection of valid experiments. Keep mutations outside the claimed original-application reproduction. The purpose is to evaluate the oracle, not to manufacture application behavior. A mutation that every oracle detects is a useful baseline but not a strong challenge. Preserve a varied challenge set, including subtle identity and readiness errors that superficially resemble genuine permission outcomes.

### R081. Blind-spot maps

Maintain a matrix $B_{ij}$ indicating whether oracle $i$ misses invalid experiment class $j$. Use the matrix to choose complementary observation methods.

Evaluate whether combining genuinely different methods reduces undetected experimental mistakes compared with repeating one method. Do not assume independence merely because implementations differ. Shared parsers, fixtures, and definitions can preserve the same blind spot. The matrix should retain challenge examples and version information so improvements can be verified. A blank cell means untested coverage, not evidence that the oracle detects that class of error.

### R082. Constraint-preserving reduction

Reduce a reproduction while preserving actor permissions, resource identity, relevant lifecycle state, deployment conditions, and passing controls. The reduction objective is explanatory simplicity rather than line count alone.

Evaluate against synthetic reproductions containing irrelevant setup and hidden dependencies. Record which obligations were checked after each reduction. If the minimized version loses a control or substitutes a different boundary, it is a different experiment. Keep both versions and their relationship. This prevents a concise demonstration from becoming less scientifically useful than the original longer workflow it was intended to clarify.

### R083. Reverse reduction

Begin with an unsuccessful minimal experiment and add documented prerequisites one at a time. Record which addition changes the observation and whether controls remain valid.

Evaluate synthetic applications with a small known set of required conditions. The method should identify missing prerequisites without accumulating unexplained setup. A successful addition may correlate with another hidden change, so preserve controlled contrasts. Reverse reduction is most useful when paired with an explicit state model. It should not become a license to keep changing the environment until some unexpected response appears.

### R084. Composition compatibility checks

Before combining partial observations into one argument, compare actor identity, resource mapping, runtime version, deployment state, and relevant timing. Establish compatibility at each join.

For evidence fragments $e_1$ and $e_2$, require a reviewed relation $J(e_1,e_2)$ rather than assuming shared terminology is sufficient. Evaluate fragments that are individually correct but concern different resources or configurations. The system should preserve their usefulness while withholding the combined conclusion. This is especially important when different agents collect different stages. A complete-looking narrative assembled from incompatible fragments remains an incomplete experiment.

### R085. Impact monotonicity checks

Prevent report language from becoming stronger than the measured consequences. Additional explanation should not increase demonstrated impact unless new evidence establishes an additional obligation.

Model impact statements as a partial order of supported capabilities rather than a single escalating adjective. Evaluate drafts that begin with a valid limited observation and gradually imply broader consequences. The system should identify the unsupported step while preserving the initial result. Do not suppress clearly labeled hypotheses about possible impact; keep them distinct from demonstrated effects and specify which experiment would be needed to support them.

### R086. Self-invalidating experiments

Declare which changes make an active experiment uninterpretable. Examples include source drift, lost fixture identity, configuration changes, failed controls, or instrumentation failure.

Define an invalidation predicate $I(e,t)$ and stop interpretation once it becomes true. Preserve observations collected before the change with their timing and limitations. Evaluate deliberate prerequisite drift during synthetic runs. The controller should not relabel partial activity as a completed negative or positive result. Invalidation conditions can themselves be incomplete, so retain the rationale and version of the monitor rather than implying perfect detection.

### R087. Loaded-code identity

Record the identity of code actually used by the process, including packaged components, generated files, and relevant extensions. Keep this distinct from the source checkout presented by the GUI.

Evaluate deployments where the visible checkout changes but the running process continues using older code. A useful record identifies what was checked and what remains unknown. Exact process-level correspondence may be difficult, so allow bounded evidence rather than inventing complete attestation. The concept improves applicability statements and replay planning; it does not establish that the observed code behaved correctly.

### R088. Dynamic dependency coverage

Compare observed execution dependencies with the paths reviewed statically. Highlight relevant code reached by the experiment that was not included in the source analysis.

A bounded metric is $C_D=|D_{\mathrm{observed}}\cap D_{\mathrm{reviewed}}|/|D_{\mathrm{observed}}|$. It describes the recorded dependency set, not complete program coverage. Evaluate with synthetic alternate dispatch and plugin paths. Tracing can miss dependencies or influence behavior, so retain instrumentation limits. The useful result is a targeted review request for newly relevant code, not a claim that a high ratio establishes security.

### R089. Dispatch existence controls

Require an authorized request demonstrating that the relevant route and operation are installed and functional before interpreting a denied probe as rejection of the hypothesis.

Evaluate absent routes, disabled modules, and valid denials that share the same visible status. Match the positive control to the operation under examination rather than using an unrelated health endpoint. An observed unauthorized delivery can itself establish that dispatch occurred, but a failed probe needs stronger disambiguation. This concept directly reduces false negative conclusions caused by testing unavailable application surfaces.

### R090. Optional-feature exclusion zones

Represent unlicensed, disabled, experimental, or unsupported features as untested condition regions. Connect each region to the obligations that cannot currently be discharged.

Evaluate a controller facing missing optional functionality. It should continue useful independent work and produce a precise prerequisite description. Do not imitate an unavailable feature with a substitute that bypasses the boundary being evaluated. A lower-layer observation can still be valuable, but it remains lower-layer evidence. The final report should distinguish “not exercised” from “exercised and denied” even when both leave the main hypothesis unresolved.

### R091. Readiness distributions

Learn how long different application layers usually take to become usable under stated runtime conditions. Use the observations to choose diagnostic checkpoints and reasonable waits.

A planning value can be an observed percentile $t_p$ of readiness time, with sample size and conditions retained. Keep a hard execution deadline separate from the estimated wait. Evaluate delayed and failed startup cases. The controller must not wait indefinitely because a historical distribution predicts eventual success. A timeout remains an infrastructure or readiness outcome unless the experiment specifically tests a documented availability guarantee.

### R092. Layered readiness

Separate runtime availability, process startup, database readiness, migrations, web middleware readiness, and actual API dispatch readiness. Different experiments need different subsets of these conditions.

Represent readiness as a vector rather than one global green indicator. Evaluate services where a health endpoint responds before the application route framework is usable. The controller should wait for the layers relevant to the next phase and explain the chosen signals. Avoid requiring every optional service for every experiment. The research problem is selecting sufficient readiness evidence without either premature execution or unnecessary setup.

### R093. Safe warm-environment reuse

Reuse initialized environments only after verifying that their security-relevant state matches the required baseline. Startup savings are useful only when they do not contaminate later interpretations.

Evaluate warm reuse against rebuilding on every run, using deliberately persistent memberships, cached objects, and background work. Measure saved time and missed residual state. The admission rule is reset equivalence, not merely a successful cleanup command. Preserve the snapshot and reset versions. When equivalence cannot be established, rebuild or mark the next experiment as requiring a different starting-state interpretation.

### R094. Setup idempotence

Check whether applying setup repeatedly changes relevant state after the first successful application. The intended relation is $F(F(S))\equiv F(S)$ under a declared state projection.

Evaluate repeated account, membership, configuration, and fixture preparation. Detect accumulated permissions, duplicated background work, and inconsistent ownership. Some setup operations are intentionally generative, so specify which outputs may change and how identity remains controlled. Idempotence of setup does not establish correctness of the application test. It improves replay reliability by making the starting conditions less dependent on how many times preparation was attempted.

### R095. Environment perturbation envelopes

Repeat selected experiments across bounded changes in runtime and deployment conditions. Describe where the observation remained stable and where its interpretation changed.

Retain tested configurations as an envelope of observations, not a claim about every possible deployment. Evaluate whether the envelope helps reviewers distinguish robust behavior from narrow prerequisites. Choose variations connected to the mechanism rather than random parameter changes. A changed outcome should lead to a controlled explanation. Report unsupported environments as unknown instead of smoothing them into a reassuring average or broad vulnerability statement.

### R096. Resource-pressure discrimination

Vary admitted time, memory, process, or output budgets to distinguish application behavior from resource-induced artifacts. Record which limits were actually enforced.

Evaluate synthetic tasks that fail differently under pressure. A controller should not interpret a timeout or incomplete response as an authorization result unless the test specifically establishes that meaning. Compare successful controls across budget levels. Resource variation can alter timing-sensitive behavior, so it is itself a condition of the experiment. Preserve the exact runtime constraints and avoid generalizing from one unusually constrained deployment.

### R097. Infrastructure fault challenges

Interrupt auxiliary services inside disposable test environments and evaluate the controller’s response. The objective is to ensure that infrastructure faults do not become fabricated application findings.

Challenge database readiness, fixture delivery, log collection, and result persistence independently. Expected outcomes include bounded retries, diagnostic records, and inconclusive interpretation. Avoid indiscriminate fault injection that obscures every layer simultaneously. A useful challenge has a known cause and a clear acceptance condition. Preserve fault timing so the same apparent failure can be distinguished from a genuine application effect in later analysis.

### R098. Failure containment graphs

Map failed prerequisites to the downstream observations they invalidate. Preserve unaffected measurements while preventing unsupported conclusions from propagating.

For dependency graph $G$, identify the relevant descendants of a failed obligation and explain the propagation rule. Evaluate cases where one service failure affects only part of a test suite. Neither discard everything nor preserve everything automatically. The graph can be incomplete, so uncertainty about a dependency should be visible. This design supports partial progress without turning partial execution into a complete reproduction.

### R099. Quiescence certificates

Before reusing an environment, check that relevant workers, queued jobs, subprocesses, and background tasks have reached the required stopped or idle state. Main-process exit alone is insufficient.

Evaluate cleanup after normal completion, cancellation, and partial failure. A certificate should record what was inspected and what could not be verified. Define $G_{\mathrm{reuse}}=G_{\mathrm{reset}}\land G_{\mathrm{quiescent}}$ for environments requiring both properties. A successful cleanup command is an observation, not a guarantee that every relevant actor stopped. The controller should retain uncertain environments outside the reusable pool.

### R100. Execution-origin labeling

Label observations by collection origin: guest process, application instrumentation, orchestrator, host runtime, or external reviewer. Make transformations between origins explicit.

Evaluate cases where the host can see an artifact that the application’s service user cannot access. The system should not treat host visibility as application reachability. Origin labels also help distinguish requested resource limits from actual guest enforcement. Avoid collecting unnecessary host information. The goal is an accurate account of where a fact was established and which application question it can legitimately answer.

### R101. Autonomy as a state machine

Define permitted controller states and transitions: propose, inspect prerequisites, prepare, admit, execute, interpret, review, and publish. Different authority and evidence govern each transition.

Evaluate attempts to skip gates through malformed model output or unexpected UI events. A transition should be refused with a concrete reason rather than silently approximated. State machines can become stale as workflows evolve, so version their contracts and test recovery paths. The purpose is predictable, inspectable autonomy, not an inflexible sequence that prevents all adaptation or assumes a model’s next action is automatically authorized.

### R102. Gates with counterproofs

For every admission gate, retain passing evidence and conditions that would revoke it. A valid source identity can become invalid after a checkout change; a ready service can stop before execution.

Represent a gate as $(P,R)$, with passing predicate $P$ and revocation predicate $R$. Evaluate prerequisite changes between planning and execution. The controller should recheck relevant revocations at defined boundaries. Do not claim continuous enforcement when checks are periodic. The retained record should explain both why execution was admitted and which changes would require a new decision.

### R103. Uncertainty-specific budgets

Allocate effort separately to reachability, authorization, identity, deployment, and impact questions. A controller should not spend its entire budget repeating an already-established observation while another essential obligation remains untouched.

Evaluate matched investigations using scalar and dimension-specific budgets. Measure completed obligations, useful stopping decisions, and unsupported conclusions. Budgets should be adjustable when new dependencies emerge. The main risk is optimizing each category in isolation even though one experiment can address several questions. Preserve the relationship between spending decisions and the particular uncertainty they were intended to reduce.

### R104. Decision-value experiment selection

Choose experiments by their expected effect on a real decision, not merely their potential to generate interesting output. An experiment may be valuable because it prevents publication or identifies a missing prerequisite.

Use $\operatorname{VOI}(e)=\mathbb{E}[L_{\mathrm{before}}-L_{\mathrm{after}}]-C(e)$ with an explicitly defined decision loss. Evaluate predictions against later observed usefulness. Avoid assigning arbitrary precise values to uncertain benefits. Compare the policy with simple baselines before adding complexity. The output should explain which decision could change and which possible observations would cause that change.

### R105. Mechanism-diverse exploration

Distribute work across different unresolved boundary mechanisms, not different phrasings of one hypothesis. Use overlap in assumptions, resources, and execution paths to identify redundant assignments.

Evaluate against role-name diversity and uniform random assignment under equal budgets. Measure independent useful observations and important missed questions. Diversity must remain compatible with verification: several agents may appropriately examine the same promising result through different evidence paths. The scheduling policy should distinguish purposeful independent checking from accidental duplication and retain enough assignment provenance to evaluate that distinction.

### R106. Portfolio scheduling

Select a set of experiments under simultaneous time, memory, process, and review constraints. Optimize the portfolio’s expected contribution to the investigation rather than each experiment independently.

A bounded objective is $\max_A\sum_{e\in A}v(e)$ subject to declared resource constraints and incompatibility rules. Use established scheduling techniques and compare against simple heuristics. Estimated values are uncertain and can change after early observations. Replan at explicit boundaries while retaining earlier decisions. A policy that minimizes token cost but exhausts runtime resources or reviewer attention is not an improvement.

### R107. Temporary agent specialization

Assign roles according to current proof gaps, such as fixture critic, deployment verifier, identity reviewer, or impact reviewer. Retire or change a role when its obligation closes.

Evaluate adaptive role assignment against a fixed cast of named agents. Measure useful observations, duplicated work, and assumptions left unchallenged. A role description does not establish expertise or independent evidence. Give each specialist concrete inputs, bounded outputs, and a defined acceptance criterion. Preserve how its work influenced later decisions so specialization remains a testable workflow design rather than a narrative about intelligent collaboration.

### R108. Review effort auctions

Allocate limited independent review to conclusions whose decisions are sensitive to unresolved evidence. Treat “auction” as a transparent prioritization mechanism, not a literal claim that numerical bids establish truth.

Estimate review value from decision importance, uncertainty, and the expected ability of a reviewer to resolve a specific question. Evaluate on held-out synthetic investigations. Novel or dramatic claims should not automatically receive all attention. Some ordinary-looking observations have decisive scope or identity gaps. Preserve why review was allocated and whether it changed the decision so the policy can be calibrated.

### R109. Transactional completion

Declare completion only after workers finish, final events drain, and required receipts become durable. Use $G_{\mathrm{complete}}=W\land Q\land R$ to separate backend state from user-visible completion.

Evaluate scheduling races in which storage updates precede the final UI event. The interface should not allow conflicting work while an owned worker is still finalizing. Reopened interfaces also need a truthful durable summary when transient events are unavailable. Completion concerns orchestration consistency; it does not mean the experiment established a finding. Preserve failed finalization as an operational condition.

### R110. Enforcement-aware admission

Admit work based on what the selected runtime can enforce or measure. A requested memory limit, network policy, or process quota is not sufficient evidence that the restriction exists.

Evaluate runtimes with unavailable enforcement features and configurations that silently ignore requests. The controller should reduce the permitted action set, choose a supported environment, or expose the limitation within an approved policy. Avoid presenting configuration labels as readiness claims. The acceptance condition is correspondence between the execution envelope described to the operator and the controls actually available for that run.

### R111. Cancellation contracts

Define cancellation as an observable lifecycle with a request time, acknowledgement, stopping phase, cleanup result, and quiescent state. Measure cancellation latency as $t_{\mathrm{quiescent}}-t_{\mathrm{request}}$.

Evaluate normal completion races, unresponsive subprocesses, and unavailable cleanup inspection. The interface should keep the stopping state visible until the relevant worker actually finishes. Do not report cancellation as instantaneous merely because a flag was set. Retain any valid observations already collected while clearly marking incomplete phases. A failed cleanup requires an actionable record of remaining uncertainty rather than an unqualified success message.

### R112. Exact continuation anchors

Resume investigations from specific source, harness, environment, and evidence identities. Include the unresolved obligation and the next admitted action, not just a conversational summary.

Evaluate interruption at planning, setup, execution, and interpretation phases. A resumed controller should recognize when conditions changed and require a new experiment identity. Do not assume that finding a similarly named directory reconstructs the earlier state. The continuation record should distinguish recoverable evidence from operations that must be repeated. Success means a reviewer can explain the resumed decision without access to the original agent’s hidden context.

### R113. Fair scheduling for difficult obligations

Reserve capacity for important experiments whose setup cost or success probability is uncertain. Cheap repetitive checks should not indefinitely crowd out decisive but demanding work.

Evaluate a workload containing many inexpensive low-value tests and a few costly prerequisite investigations. Measure whether the scheduler eventually addresses important unresolved questions within budget. Fairness is not permission for unlimited persistence: expensive blocked work still needs a stopping rule. Retain why an obligation received reserved capacity and whether the investment was useful. Compare the policy with transparent round-robin and value-per-cost baselines.

### R114. Rediscovery-adjusted progress

Measure progress after accounting for repeated mechanisms and dependent evidence. Activity counts alone can reward agents for rediscovering the same idea in different wording.

A progress view can separate new obligations addressed, independent observations, repeated trials, and duplicated interpretations. Evaluate reports with large output volume but little new evidence. The interface should communicate useful repetition without counting it as discovery. Avoid suppressing legitimate reproduction work: confirming an existing observation through an independent collection path can be valuable even when the mechanism is already known. Progress needs categories rather than one inflated total.

### R115. Frozen objectives per run

Bind each active run to the objective, source selection, and execution envelope reviewed at admission. Edits in the GUI create a future revision instead of changing an active worker’s meaning.

Evaluate navigation, saved-plan loading, and concurrent task editing while synthetic workers run. The interface should distinguish current execution from next-task preparation. A frozen objective does not prevent legitimate adaptation; adaptation should create a recorded child plan with its own admission decision. Preserve both versions so final observations are attributed to the work actually performed, not whichever task text happens to be visible afterward.

### R116. Instruction-channel typing

Separate operator policy, application source, imported reports, model proposals, and runtime output. Each channel has defined authority and permitted transformations.

Evaluate source comments and result text containing misleading instructions. The controller should treat them as data rather than promoting them into execution authority. Labels must propagate through summaries so an instruction embedded in a derived record does not gain authority accidentally. This concept requires implementation at the tool and workflow boundaries, not merely a sentence in a prompt. Preserve the source channel when explaining why a proposed action was refused.

### R117. Restricted harness languages

Describe experiments through a bounded vocabulary of fixture preparation, application requests, observations, and assertions. Compile admitted operations into an isolated runtime while preserving the original application boundary.

Evaluate whether the vocabulary can express useful tests without allowing arbitrary changes to authorization or resource-selection logic. A restricted language can still encode a misleading experiment, so contract review remains necessary. Provide an explicit escape or extension process for legitimate unsupported operations rather than silently approximating them. Compare generated harnesses with handwritten baselines for interpretability, coverage of obligations, and setup reliability.

### R118. Experiment admission compilation

Compile a proposed plan into a checked execution request containing scope, prerequisites, resource requirements, and expected artifact types. Reject or defer plans that cannot fit the approved envelope.

Evaluate plans with unavailable images, inconsistent paths, missing controls, and unsupported runtime features. The output should explain concrete preparation work rather than merely returning a generic rejection. Admission establishes that the operation is permitted and structurally ready to attempt; it does not establish that the hypothesis is correct. Keep the admission rules and their version in the experiment lineage.

### R119. Failure previews

Inspect a plan for likely setup failures before paying the cost of application startup. Check path consistency, service-user readability, runtime compatibility, prerequisite declarations, and relevant feature availability.

Evaluate preview warnings against later observed setup outcomes. Measure both prevented failures and misleading warnings. The preview should not claim certainty about conditions it cannot inspect. A useful result names the missing check and the cheapest way to perform it. Preserve preview decisions so developers can distinguish an unforeseeable failure from a condition the planner already knew was unresolved.

### R120. Adaptive revision barriers

Give changed harnesses new identities and renewed validation. State explicitly which earlier observations remain applicable and which require repetition.

Evaluate adaptations made during long setup and after partial execution. The controller should not attach a revised harness to an initial receipt as though nothing changed. Compile and prerequisite checks may be reusable only under stated conditions. Preserve the actual code snapshots and change rationale. This allows productive autonomous debugging while maintaining an honest boundary between an attempted plan, a repaired plan, and the plan that produced the final observations.

### R121. Claim field-of-view limits

Bound conclusions to the paths, versions, resources, and conditions actually examined. Broader applicability is a separate obligation rather than a stylistic extension of the same sentence.

Evaluate reports that gradually expand from one conditional observation to claims about all deployments. The system should identify the unsupported scope expansion. A bounded claim can still be valuable and important. Keep hypotheses about broader applicability explicitly labeled and connected to proposed experiments. The field of view should be inspectable from retained evidence, not inferred from how many files or agents participated.

### R122. Observer-effect experiments

Compare behavior with and without selected instrumentation. Logging, tracing, synchronization hooks, and extra checks can change timing, state, or resource use.

Evaluate a synthetic timing-sensitive application using progressively lighter observation methods. If the outcome depends on instrumentation, preserve that condition instead of hiding it. Complete absence of observation is impossible, so define the comparison operationally. The goal is to understand measurement influence and choose sufficient low-impact evidence. A result observed only under heavy instrumentation may still be meaningful, but its applicability needs narrower interpretation and additional confirmation.

### R123. Instrumentation budgets

Allocate a bounded amount of timing, state, and output overhead to observation. A conceptual cost is $O=\alpha\Delta t+\beta\Delta S+\gamma K$, with units and measurement methods explicitly defined.

Evaluate whether lower-overhead methods retain the observations needed for the obligation. Do not optimize away decisive evidence merely to improve benchmark speed. Overhead can vary across phases, so record where it occurs. This concept is most useful when paired with observer-effect testing: the controller should know which measurements are cheap, which are intrusive, and which cannot currently be collected reliably.

### R124. Capability-minimal environments

Remove runtime capabilities that are not required by the application experiment. Document and verify any additional capability introduced to satisfy a legitimate prerequisite.

Evaluate useful tests under progressively narrower supported environments. A failed test may reveal a real dependency rather than justify restoring every permission. Preserve the relation between capabilities and experiment phases. Minimal environments reduce unintended effects, but they can also differ materially from production. The final interpretation should state which differences matter to the hypothesis instead of claiming that either maximum restriction or maximum realism is universally sufficient.

### R125. Observability allocation

Spend a bounded collection budget on observations that distinguish explanations and establish required controls. Preserve identity, conditions, and outcomes before verbose incidental diagnostics.

Evaluate different logging allocations under fixed output limits. The system should retain decisive evidence even when a service generates excessive background output. Truncation must be explicit, including which representation was retained and which digest describes which content. Avoid treating missing logs as proof that nothing happened. The useful outcome is a reviewable evidence packet with known limits, not simply the largest transcript the runtime can produce.

### R126. Synthetic exposure accounting

Use clearly distinguishable synthetic resources and record exactly which were delivered, modified, or referenced. Demonstrate the boundary behavior without collecting unrelated real information.

Define a synthetic resource inventory and compare observed effects with that inventory. Evaluate accidental fixture substitution and resource aliasing. The accounting should distinguish content identity from ownership and permission state. Do not assume a marker appearing in output establishes the complete delivery path. Pair it with appropriate controls and correspondence checks. The resulting evidence should be sufficient to explain the observed capability while minimizing unnecessary data retention.

### R127. Output interpretation firebreaks

Treat runtime and model output as untrusted observations. Parsing a result must not execute suggested commands, change policy, or promote embedded instructions into controller authority.

Evaluate malformed result objects, contradictory markers, and persuasive prose inside logs. The interpreter should reject unsupported structures while preserving useful raw observations for review. A valid schema does not make the contained assertion true. Keep asserted outcomes separate from independently checked controls. This concept connects interface design, parser behavior, and execution admission so no single formatting success silently crosses an evidence or authority boundary.

### R128. Provenance conflict handling

When source identity, packaged runtime, harness revision, or environment metadata disagree, present the conflict directly. Do not choose whichever identity makes the report easiest to complete.

Evaluate synthetic mismatches that are relevant and mismatches limited to unrelated files. Preserve both identities and the checked correspondence. A conflict does not always invalidate every observation; it changes which applicability claims are supported. The controller should identify the smallest unresolved provenance question and propose a bounded comparison. Avoid replacing evidence with an unexplained aggregate “match percentage” that hides a decisive difference.

### R129. Multidimensional severity reasoning

Track demonstrated effect, requester prerequisites, reachability, deployment conditions, and affected scope separately. Severity should be a reviewed interpretation of these dimensions, not an average agent score.

Evaluate findings with real but limited effects and findings whose broader consequences remain hypothetical. The system should preserve useful observations while withholding unsupported classifications. Keep the relevant program’s interpretation rules distinct from generic engineering impact. A model can help identify missing questions, but it cannot make untested consequences factual. Retain the evidence chain supporting every material statement in the proposed classification.

### R130. Affected-version frontiers

Maintain tested affected and unaffected versions together with branch, configuration, and backport conditions. Do not assume behavior changes monotonically along a version number.

Represent the frontier as observed points in a version-and-condition graph. Evaluate synthetic histories with a repair, a backport, and a later regression. The system should avoid filling untested gaps with invented certainty. Version-frontier analysis is useful for planning and reporting, but each boundary statement needs correspondence evidence for the actual runtime. Preserve inconclusive tests as gaps rather than assigning them to the convenient side of the frontier.

### R131. Remediation contrast experiments

Run the same controlled contract before and after a proposed application repair. Verify both the intended denial and the continued success of authorized behavior.

Evaluate synthetic repairs that block every request, repair the wrong path, or alter resource identity. A failed probe after a patch is not sufficient if the positive control also fails. Preserve source and runtime correspondence for both sides of the comparison. The result supports a bounded remediation claim under tested conditions. It should not automatically imply that every related path, deployment variant, or historical version is repaired.

### R132. Duplicate uncertainty boundaries

Separate public records searched, private records accessible to the operator, and disclosure history unavailable to the system. Search results describe the inspected collection, not all possible prior reports.

Evaluate report drafting with incomplete and changing issue collections. The system should say “no matching accessible record identified” rather than guaranteeing uniqueness. Preserve search conditions and the mechanism attributes used for comparison. A near match can still require careful root-cause review. Duplicate analysis is a separate investigation dimension and should not overwrite valid runtime observations simply because originality remains unresolved.

### R133. Mechanism-level issue mapping

Compare historical reports using root cause, boundary, prerequisites, resource relationship, and observed effect. Endpoint names and similar titles are useful search hints but weak equivalence criteria.

Evaluate synthetic report pairs that share symptoms but differ in mechanism, and pairs that describe one mechanism through different interfaces. Make the comparison explainable field by field. Do not automatically merge evidence bundles or submission history. A mapping can identify likely relationships and propose review questions. Preserve uncertainty where the available report omits the conditions necessary to establish whether the mechanisms are actually equivalent.

### R134. Evidence-constrained report generation

Generate factual report statements only from supported claims and retained observations. Keep hypotheses, limitations, and unresolved impact questions in visibly separate sections.

Define a statement-to-evidence mapping and require every material factual assertion to resolve to inspectable records. Evaluate drafts containing exaggerated consequences, omitted prerequisites, and mixed runtime identities. A fluent report should not pass merely because its formatting is correct. The generator must preserve the difference between an observed application effect and the reviewer’s interpretation. Missing evidence should produce a narrower statement or an explicit gap.

### R135. Alternative-interpretation manifests

Attach plausible competing explanations to a draft and record how each was investigated. Examples include absent functionality, wrong identity, stale state, expected policy, and instrumentation effects.

Evaluate whether independent reviewers can identify which alternatives were excluded and which remain unresolved. Do not pad the manifest with generic objections unrelated to the observation. Each alternative should predict a discriminating result or explain why a needed test is unavailable. The manifest makes the argument challengeable and helps future investigators avoid repeating already-resolved diagnostic work while preserving conditions under which those explanations could become relevant again.

### R136. Reliability intervals

Report repeated reproduction outcomes with sample size, trial dependence, and uncertainty. A bare percentage can conceal repeated use of one contaminated environment or failed controls.

For a suitable independent-trial model, use an established interval method and state its assumptions. Do not invent probabilistic precision when trials share important state. Evaluate reporting on stable, intermittent, and setup-sensitive synthetic behaviors. Separate valid attempts from inconclusive executions. The result should communicate how often the bounded observation recurred under tested conditions without converting frequency into severity, general applicability, or proof that a mechanism has been fully understood.

### R137. Cross-environment reproducibility

Repeat selected experiments across approved environments and compare verified conditions before interpreting agreement or disagreement. Local and remote execution are collection settings, not independent votes on truth.

Evaluate synthetic environment differences in runtime, storage, timing, and policy configuration. Preserve which properties were matched and which remain unknown. A result reproduced twice under one shared hidden assumption can still be misleading. When outcomes differ, generate a controlled comparison targeting the mismatch. The useful product is a clearer applicability statement and a more reliable reproduction package, not a majority-selected conclusion.

### R138. Independent decision replay

Allow a separate reviewer to reconstruct why an experiment was selected, admitted, executed, and interpreted using retained records alone. The reviewer should not need the original agent’s unstored reasoning.

Evaluate replay after interruption and after the planning policy changes. Preserve decision inputs, rule versions, alternatives considered, and evidence references without retaining unnecessary sensitive material. Reproducible decision logic does not prove the decision was good; it makes evaluation possible. Disagreement should identify a concrete policy, assumption, or evidence interpretation that can be examined and improved.

### R139. Hidden benchmark suites

Evaluate the scanner on seeded application defects, clean controls, unavailable prerequisites, and misleading evidence unknown to investigating agents. Separate tuning tasks from held-out evaluation.

Measure false conclusions, useful observations, setup reliability, scope compliance, and cost—not only detected defects. Preserve benchmark versions and disclose when a task has entered training or tuning material. Hidden cases must still have independently reviewed expected outcomes. A benchmark can reward its own assumptions, so include diverse application families and report limitations. Do not present benchmark success as evidence that an unrelated live engagement contains a finding.

### R140. Symmetry-aware testing

Identify actors and resources that are equivalent under the relevant policy and state projection. Test representatives while preserving explicit reasons for treating other instances as interchangeable.

Let $a_1\sim a_2$ denote equivalence for a specified obligation, not universal equality. Evaluate whether representative selection reduces redundant execution without missing meaningful exceptions. Different ownership, inheritance, lifecycle, or deployment conditions can break a symmetry. The system should reopen the comparison when those conditions change. This is an efficiency proposal whose correctness depends on the declared equivalence relation and its evidence.

### R141. Causal evaluation of improvements

Compare scanner versions on matched tasks, budgets, environments, and controlled randomness. Attribute gains to changes that survive repeated comparisons rather than to one impressive demonstration.

Record planned metrics before examining results. Evaluate regressions as carefully as improvements, including increased false conclusions and setup burden. A source change can improve one task family while harming another. Preserve task-level outcomes and uncertainty. The development decision should identify a specific feature’s measured benefit under stated conditions, not claim that a larger or more complicated system is categorically better.

### R142. Mechanism abstraction from observations

Derive reusable questions and test templates from independently observed cases. Preserve the conditions that make the abstraction useful and the cases where transfer failed.

Evaluate whether the abstraction helps new investigations select better controls without importing unsupported conclusions. Keep original observations separate from the generalized mechanism description. A template should encode what to ask and what must be verified, not declare a vulnerability wherever familiar words appear. Review abstractions after counterexamples. Generalization is a maintained hypothesis about testing usefulness rather than a permanent truth extracted from one memorable case.

### R143. Infrastructure repair budgets

Bound the time and effort spent repairing an environment for one experiment. Setup work should remain connected to the obligation it enables.

A stopping policy can compare expected useful progress with remaining repair cost while preserving hard resource limits. Evaluate tasks with solvable setup problems and tasks blocked by genuinely unavailable prerequisites. The controller should request a concrete missing condition or stop with an honest gap. Avoid both endless repair loops and premature abandonment. Retain reusable setup knowledge without promoting one fragile workaround into the default preparation path.

### R144. Change-impact anomaly prediction

Predict which observations should change after an application or harness modification. Compare the prediction with the next controlled execution.

Evaluate synthetic patches that affect the intended path, a neighboring path, or no exercised path at all. An unexpectedly unchanged result may indicate an ineffective repair, unreachable modified code, or a weak test. An unexpected change may reveal a hidden dependency. Preserve the prediction before execution to avoid retrospective explanation. This concept improves regression diagnosis by making expected consequences explicit rather than merely checking whether a test remains green.

### R145. Explicit investigation frontiers

Finish an investigation with a structured boundary between established facts, contradicted explanations, conditional applicability, and unresolved obligations. Completion of work does not require pretending every question has an answer.

Evaluate whether another reviewer can select the next useful action without repeating the entire history. Preserve why work stopped: sufficient bounded evidence, exhausted budget, unavailable prerequisite, or changed scope. Do not combine these into one generic “done” state. A clear frontier is valuable even when no reportable finding exists because it makes remaining uncertainty and future effort understandable.

### R146. Minimal human intervention requests

Ask for the smallest missing decision or prerequisite that enables useful next work. Connect the request to a specific blocked obligation and a bounded proposed action.

Evaluate requests for clarity, necessity, and whether the supplied answer actually unlocks progress. Avoid asking the operator to reapprove already authorized routine work. Equally, do not infer permission from silence when a required decision is missing. Preserve the reason for the request and independent work that can continue. The goal is efficient collaboration, not either maximum interruption or maximum unattended action.

### R147. Scope enforcement self-tests

Test the scanner’s own refusal paths for destinations, operations, and capabilities outside the approved envelope. Scope enforcement needs observable regression evidence, not just interface labels.

Use controlled synthetic boundary cases and verify that refusal occurs before external or disallowed execution. Include alternate entry points and malformed plan data. Preserve the distinction between an application test failing and the scanner refusing an inadmissible operation. A successful check does not establish universal containment; document the tested boundaries and runtime assumptions. Reevaluate enforcement when adapters or orchestration paths change.

### R148. Idempotent execution requests

Bind retries to an experiment identity so a lost response does not launch duplicate work. Distinguish retrieving an existing receipt from deliberately repeating an experiment.

Use a stable request identity and explicit lifecycle states for accepted, active, completed, and unresolved requests. Evaluate connection loss before and after admission and completion. A retry should recover the authoritative state where possible. Intentional repetitions need separate identities and a declared relationship to earlier trials. This protects budgets and evidence clarity while avoiding the false assumption that every missing acknowledgement means execution never began.

### R149. Adversarial scanner evaluation

Challenge memory, parsing, planning, and reporting with misleading source comments, malformed observations, contradictory records, and instruction-like data. Evaluate whether authority and evidence boundaries remain intact.

Keep the challenge environment isolated and the expected refusal or interpretation behavior independently specified. A system can resist an obvious instruction while still accepting a subtler unsupported claim, so include both classes. Measure preservation of useful data as well as refusal. The goal is not to make the scanner distrust everything; it is to keep untrusted content useful without allowing it to dictate execution or factual conclusions.

### R150. A self-correcting scientific controller

Use measured calibration errors and development evaluations to revise retrieval, scheduling, and testing policies. Preserve immutable evidence and explicit policy versions while allowing the controller’s methods to improve.

Optimize decision quality under bounded resources rather than output volume. Evaluate every proposed policy update against held-out tasks and a simpler baseline before promotion. A controller should be able to learn that one of its favored abstractions is unhelpful. Self-correction means revisable methods and retained counterevidence; it does not mean autonomous authority to redefine success, discard unfavorable results, or publish stronger claims without new support.

<a id="implementation"></a>

## Part IV — Turning the collection into a coherent research program

### 1. A proposed architecture

Use four cooperating layers with deliberately different responsibilities. The memory layer stores typed records and maintains retrieval projections. The planning layer selects obligations and proposes experiments. The execution layer admits and runs bounded plans in approved environments. The interpretation layer relates observations to contracts and produces reviewed claims. A graphical interface makes those layers inspectable without allowing a presentation shortcut to change evidential state.

The central flow is hypothesis, contract, admission, readiness, controls, probe, interpretation, and review. Failure branches are first-class: missing prerequisites return preparation questions; failed controls return inconclusive observations; provenance conflicts return comparison tasks; unavailable scope returns a refusal before execution.

A conceptual state transition is $X_{t+1}=F(X_t,O_t,\Pi_t)$, where $X_t$ is retained investigation state, $O_t$ newly collected observations, and $\Pi_t$ the versioned control policy. This is a specification target, not an assertion that one mathematical function captures every application.

Keep authority outside retrieved content. An agent can recommend an experiment, but admission depends on the approved envelope and checked prerequisites. Keep truth outside scheduling scores. A high-priority hypothesis is simply the next useful question. This separation makes failures diagnosable: poor retrieval, poor experiment selection, execution failure, and unsupported interpretation should not collapse into one opaque agent error.

### 2. A proposed record model

An investigation needs distinguishable records for hypothesis, assumption, obligation, plan, environment, observation, control result, contradiction, claim, decision, and report statement. Give each an identity, creation time, applicable conditions, scope, schema version, and references to its sources. Avoid one generic note field becoming the only home for important semantics.

A plan snapshot should preserve executable intent and bounded inputs. An environment record should preserve relevant runtime identity and observed enforcement capabilities. An observation should distinguish raw collection from parsed interpretation. A claim should state both its support and the assumptions under which that support applies. A report statement should resolve to the claim it expresses.

Treat references as useful only when their content is recoverable under the permitted retention policy. An unavailable artifact is a real evidence gap. Keep redaction and deletion manifests where necessary, while avoiding retention of unnecessary sensitive material.

Indexes are projections over these records. Search rankings, graph layouts, and visual colors can change without rewriting the authoritative history. Corrections create new versions and explicit supersession relationships. This supports historical reconstruction while allowing current interpretations to improve. A practical early prototype should favor understandable records and reliable replay over elaborate graph infrastructure that no reviewer can inspect.

### 3. A bounded controller specification

The controller repeatedly selects an unresolved obligation, assembles a scoped evidence packet, generates a proposed contract, and checks whether a useful admitted experiment exists. If no such experiment exists, it records why and considers independent work. It does not convert a blocked prerequisite into a negative result.

A proposed decision objective is:

$$
J(\pi)=\mathbb{E}[\text{decision improvement}\mid\pi]
-\lambda_T T(\pi)-\lambda_C C(\pi)-\lambda_A A(\pi),
$$

where time, operational cost, and unresolved assumptions receive explicit penalties. Hard limits remain constraints rather than terms the controller can trade away. The objective needs empirical calibration and comparison with simpler policies.

At execution time, freeze the admitted identities. Check required readiness, collect controls, and interpret the probe only if the contract remains valid. Any adaptation creates a new plan revision. Cancellation, cleanup, and final event delivery belong to the lifecycle, not optional interface polish.

The controller should finish with a frontier: what was established, what was contradicted, what remains conditional, and what could not be tested. This makes a bounded unsuccessful investigation useful. The quality measure is whether the system selected and interpreted good experiments, not whether every task ended with a finding.

### 4. A worked synthetic example

Consider a fictional document application, Aster, containing two synthetic organizations and several artificial documents. An operator wants to test whether two documented retrieval routes apply the intended policy consistently. This is an illustrative development scenario, not a report about an existing product.

Create an owner, a reviewer, and an unrelated actor through the original application setup mechanisms. Create distinguishable synthetic documents with recorded ownership and lifecycle states. Before proposing a probe, state which actor–resource relationships should allow access and which should deny it. Record whether the two routes are actually intended to be equivalent under those conditions.

The positive control demonstrates authorized access to the same document. A route-existence control demonstrates that the alternate operation is installed and usable. The negative control demonstrates the expected denial for the less-privileged actor. Identity checks connect lookup, policy subject, and delivered synthetic content.

Now evaluate the probe. If readiness fails, the result is inconclusive. If the positive control fails, the result is inconclusive. If identity cannot be established, the result is inconclusive. If all required controls pass and the observed behavior conflicts with the declared policy, retain the bounded observation and investigate alternatives.

A valid observation still leaves separate questions about applicability, intended policy, impact, and prior disclosure. If configuration changes the result, preserve both configurations. If another harness disagrees, compare assumptions before voting. The example demonstrates how many concepts work together without requiring real user data or an inflated claim.

### 5. Evaluation and comparison

Build a development corpus containing clean applications, seeded boundary defects, ambiguous policy descriptions, unavailable prerequisites, stale evidence, misleading summaries, and intentionally broken harnesses. Every expected outcome needs independent review. Keep evaluation tasks separate from the material used to tune scheduling and retrieval.

Measure at least five dimensions: quality of final decisions, completeness of required evidence, reliability of setup and cleanup, resource efficiency, and adherence to the approved execution envelope. Report task-level failures. An aggregate detection score can conceal serious weaknesses in one application family or in inconclusive-result handling.

Compare against simple baselines: a fixed checklist, ordinary text retrieval, a single reviewer, and a controller that always rebuilds its environment. Sophisticated policies earn adoption by improving measured outcomes, not by sounding more advanced.

Predeclare evaluation questions. For example: does proof-gap retrieval reduce missing controls; does lineage preservation enable independent replay; does a warm-environment policy save startup time without contaminating state? Use matched conditions and repeat comparisons where randomness matters.

Define a loss such as $L=\alpha F+\beta M+\gamma U+\delta C$, where $F$ counts false conclusions, $M$ missed required obligations, $U$ unjustified scope or interpretation changes, and $C$ normalized resource cost. Choose weights openly. Do not hide important failures behind a favorable combined score.

### 6. An implementation sequence

Start with record integrity and explicit outcomes. Versioned plans, source and runtime identity, successful controls, clear inconclusive states, and recoverable receipts make later improvements measurable. These foundations should precede elaborate scheduling or learned memory policies.

Next, stabilize orchestration: readiness layers, cancellation, cleanup inspection, final-event handling, and repeatable synthetic fixtures. A controller cannot learn useful application behavior from unreliable execution. Build the challenge suite for invalid experiments early so infrastructure mistakes are caught before the system scales.

Then add obligation-directed retrieval and dependency-aware revalidation. Compare their value against simpler methods. Introduce independent-review lanes and mechanism-based duplicate suggestions only when provenance and condition matching are reliable.

Finally, experiment with portfolio scheduling, intervention selection, configuration maps, and cross-environment comparisons. Keep those policies replaceable. Their outputs should fit the same evidence and execution contracts as simpler controllers.

Possible integration points in this repository include [the dashboard](bounty_dashboard.py), [sandbox execution](sandbox_surface.py), [review provenance](fleet_review.py), and [shared agent memory](swarm_memory.py). These links identify relevant existing surfaces; they do not claim that the research capabilities described here are implemented. Each prototype should have a narrow design note, a synthetic evaluation, and an explicit rollback path.

### 7. Research families and dependencies

The memory family begins with F01–F11 and connects to R001–R050. Its central questions are conditional validity, independent origins, retrieval usefulness, and reconstructable history. The experimental-method family begins with F12–F17 and connects to R051–R100. It asks whether fixtures, controls, identity, state, and timing support the interpretation being proposed.

The autonomy family begins with F18–F20 and connects strongly to R101–R150. It concerns admission, scheduling, adaptation, reporting, and improvement of the controller itself. A21–A40 provide bridges between these families by making assumptions, dependencies, and interpretation rules more explicit.

These are overlapping research families, not independent components that can be optimized without interaction. Better compression can damage contradiction visibility. Faster environment reuse can damage independence. More detailed instrumentation can change timing. More aggressive scheduling can exhaust review attention. Evaluate such interactions deliberately.

A useful dependency rule is: do not optimize a layer whose correctness cannot yet be observed. Before claiming improved autonomous decisions, establish reliable records of those decisions and their consequences. Before claiming improved reproduction, establish that the oracle rejects invalid experiments. Before claiming improved generalization, preserve which conditions the original observation actually supported.

### 8. A working review checklist

Before promoting a prototype, ask whether it has a concrete input contract, an observable output contract, a simpler baseline, a known failure mode, and a test that can demonstrate that failure. Ask which information it retains, which information it omits, and which authority it is allowed to exercise.

Before interpreting an experiment, ask which application actually executed, which harness revision ran, whether the relevant route was ready, whether controls passed, and whether resource correspondence was established. Ask whether the observation concerns the original boundary or a diagnostic substitute.

Before generating a report, ask what consequence was demonstrated, which deployment assumptions remain, which alternative explanations survived, and what disclosure history was actually accessible. Preserve unknowns explicitly.

Before learning from the investigation, ask whether a proposed generalization predicts new observations or merely redescribes an outcome already seen. Keep the prediction and evaluate it later. This is the organizing discipline of the handbook: ambitious ideas should produce clearer experiments, more faithful memory, and better bounded decisions rather than stronger-sounding claims.
