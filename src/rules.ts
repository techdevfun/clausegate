export const VERSION = "0.1.0";

export type Severity = "excluded" | "review";

export interface RuleDef {
  id: string;
  severity: Severity;
  title: string;
  why: string;
  fix: string;
  patterns: RegExp[];
}

/**
 * Pattern rules for bespoke license clauses that an SPDX identifier
 * hides. Patterns are verb frames, not sentence templates: a
 * prohibition or exclusion verb frame combined with its object
 * (a named party, training/AI/crawl activity, commercial use, a
 * field of use), in either word order. The prohibition frame is
 * shared across rules: modal-not, not-permitted/allowed/
 * authorized, the covenant frame ("you agree/covenant/undertake/
 * promise not to ..."), the negated-permit frame ("this license
 * does not permit/allow/authorize ...", "nothing herein
 * permits ..."), and refrain-from all combine with each rule's
 * object, so a ban does not slip through by changing its verb.
 * They run per sentence
 * segment (wrapped lines joined to the sentence or paragraph end
 * in scan.ts) over license-like files only. Standard-clause spans
 * (for example the Apache patent-termination clause) and benign
 * double negations ("nothing in this license prohibits ...") are
 * stripped at clause level in scan.ts, so verbatim MIT/Apache/BSD/
 * GPL text stays CLEAR without hiding a bespoke restriction that
 * shares the line or paragraph.
 */
/**
 * Shared prohibition frames (round 4). One definition, combined
 * with each rule's object below, instead of a per-rule verb list:
 *
 * - COVENANT: "you agree not to train/crawl/use commercially",
 *   "the licensee covenants/undertakes/promises not to ...",
 *   "you agree to not ...", "you agree that you will not ...".
 * - NEGATED_PERMIT: "this license/grant does not permit/allow/
 *   authorize commercial use", "nothing herein permits crawling",
 *   "no provision of this license permits training". The object
 *   still has to be a restricted activity, so GPL's "does not
 *   permit incorporating your program into proprietary programs"
 *   stays CLEAR.
 * - REFRAIN: "shall refrain from training/offering ...".
 */
const COVENANT = String.raw`(?:agree|agrees|covenant|covenants|undertake|undertakes|promise|promises)(?: not to| to not| that (?:you|the licensee|licensee|it|they|he|she) (?:will|shall|must) not)`;
const NEGATED_PERMIT = String.raw`(?:(?:[Dd]oes|do|shall|will) not (?:permit|allow|authori[sz]e)|[Nn]othing (?:herein|in this (?:licen[cs]e|agreement|document)) (?:permits|allows|authori[sz]es)|[Nn]o (?:provision|part|term) (?:of|in) this (?:licen[cs]e|agreement|document) (?:permits|allows|authori[sz]es))`;
const REFRAIN = String.raw`refrain\w* from`;
/** Covenant / negated-permit / refrain frame, for object patterns. */
const SHARED_BAN = String.raw`(?:${COVENANT}|${NEGATED_PERMIT}|${REFRAIN})`;
/** A capitalized named party, never a generic license subject. */
const PARTY = String.raw`(?<![\w.])(?!(?:This|The|It|You|Use|Software|Program|Work|Code|License|Licence|Grant|Permission|Licensee|Licensor|Users?|Recipients?|Anyone|Contributors?|Affirmer|Scrapers?|Crawlers?|Bots?|Spiders?|Harvesters?|Commercial|Business|Direct|Only|Permitted|Government|Classroom|Rights?|Offering|Providing|Making|Hosting|Access|Network|Data|Training|Crawling|Businesses|Companies|Enterprises|Corporations|Customers|Clients|Organizations|Organisations|Entities|Others|Commercial|Corporate|Enterprise|Business)\b)[A-Z][\w&.'-]*(?: [A-Z][\w&.'-]*){0,3}(?: and (?:its|their) (?:affiliates|subsidiaries|parents?|parent companies|affiliated companies))?`;
/**
 * Indirect-use preposition (round 6): the standard frame that
 * blocks a named party acting through a third party, "on behalf
 * of <Party>", and its benefit twin "for the benefit of <Party>".
 * Combined with every prohibition frame in the excluded-party
 * rule; the extracted party is the one after the preposition.
 */
const BEHALF = String.raw`(?:on behalf of|for the benefit of)`;
/**
 * Source-available beneficiary (round 8): the people a hosted or
 * deployed copy would serve. Customers/others are the standard
 * beneficiary nouns next to third parties; a ban frame is always
 * required, so permission and docs wording stays CLEAR.
 */
const BENEF = String.raw`(?:customers|clients|others|third parties|any third party|the public|end users|external users|external customers|external clients)`;
const CLASS = String.raw`(?:companies|businesses|enterprises|corporations|corporate entities|business entities)`;
/** Build a case-insensitive pattern from shared frame fragments. */
const frame = (source: string): RegExp => new RegExp(source, "i");
/**
 * Case-sensitive variant for named-party frames: the party slot
 * must stay a capitalized name, so these patterns cannot use the
 * i flag (it would let [A-Z] match generic lowercase subjects).
 */
const frameCS = (source: string): RegExp => new RegExp(source);

export const RULES: RuleDef[] = [
  {
    id: "excluded-party",
    severity: "excluded",
    title: "Excluded party named in the license text",
    why: "The license grants rights to everyone except a named party. If that party is you, your employer, or your customer, the grant does not cover you even when metadata says MIT.",
    fix: "Check whether the named party covers you. If it does, do not adopt the dependency without written permission or a different license. If it does not, record an allow entry with owner, expiry and rationale.",
    patterns: [
      /excluded part(y|ies)/i,
      /prohibited part(y|ies)/i,
      /denied part(y|ies)/i,
      /\b(is|are) excluded from (this|the) (grant|license|licence|permission)\b/i,
      /\bexcluded from (this|the) (grant|license|licence)\b/i,
      /\b(grant|license|licence|permission) excludes\b/i,
      /\bexcludes\s+[A-Z][\w&.'-]*/,
      // "No rights are granted to <Party>", but not GPL-3's "gives
      // no permission to license the work in any other way": the
      // word after "to" must not be an infinitive verb.
      /no (rights|license|permission|grant)[^.]{0,70}\bto\s+(?!license\b|use\b|copy\b|modify\b|distribute\b|sublicense\b|sell\b|make\b|the\b)/i,
      /(rights|license|permission) (is|are) not granted to/i,
      /not (licensed|granted|available) to [A-Z]/,
      /does not (apply|extend) to [A-Z]/,
      // "does not grant any rights to <Party>" (rights/license, not
      // "permission to use the trade names" - that is stripped as a
      // trademark carve-out before patterns run).
      /does not grant (any )?(rights|a license|the license|any license)\b[^.]{0,40}\bto\s+\w/i,
      /do(es)? not confer (any )?(rights|a license)\b[^.]{0,40}\bto\s+\w/i,
      /no grant is made to\s+\w/i,
      /with the exception of\s+[A-Z][\w&.'-]*/,
      /with the exception of\s+(?!the\b|a\b|an\b|those\b|these\b|that\b)[a-z][\w&.'-]*(?: [a-z][\w&.'-]*){1,3}/,
      /\bexcept (for )?(?!as\b|to\b|that\b|where\b|when\b|in\b|under\b|by\b|with\b)[A-Z][\w&.'-]*(?: [A-Z][\w&.'-]*){0,3}/,
      // Lowercase party after a grant-to-everyone shape:
      // "Rights are granted to everyone except northwind model labs."
      /\b(granted|licensed|available) to\b[^.]{0,60}\bexcept (for )?(?!as\b|to\b|that\b|where\b|when\b|in\b|under\b|by\b|with\b)\w/i,
      /\b(everyone|everybody|any person|any party|all persons|all users|all parties|the public)\b[^.]{0,40}\bexcept (for )?(?!as\b|to\b|that\b|where\b|when\b|in\b|under\b|by\b|with\b)\w/i,
      // Subject frames: the banned party is the sentence subject,
      // not a generic "you". The subject must be a capitalized
      // name (generic subjects like You / Licensee / This / The
      // are excluded so GPL "You may not copy ..." and Apache
      // trademark language stay CLEAR).
      // "Northwind Model Labs is not eligible to use this software."
      // "Globex Inc. is not entitled to access the code."
      /(?<![\w.])(?!(?:This|The|It|You|Use|Software|Program|Work|Code|License|Licence|Grant|Permission|Licensee|Licensor|Users?|Recipients?|Anyone|Redistribution|Sublicensing|Commercial|Automated|Training|Scraping|Crawling|Businesses|Companies|Enterprises|Corporations|Customers|Clients|Organizations|Organisations|Entities|Others|Commercial|Corporate|Enterprise|Business)\b)[A-Z][\w&.'-]*(?: [A-Z][\w&.'-]*){0,3} (?:is|are) not (?:eligible|entitled|licensed|permitted|allowed|authorized) (?:to|under|for)\b/,
      // "Northwind is barred/banned/excluded/prohibited from using..."
      /(?<![\w.])(?!(?:This|The|It|You|Use|Software|Program|Work|Code|License|Licence|Grant|Permission|Licensee|Licensor|Users?|Recipients?|Anyone|Businesses|Companies|Enterprises|Corporations|Customers|Clients|Organizations|Organisations|Entities|Others|Commercial|Corporate|Enterprise|Business)\b)[A-Z][\w&.'-]*(?: [A-Z][\w&.'-]*){0,3} (?:is|are) (?:barred|banned|excluded|prohibited|forbidden) from (?:using|accessing|copying|distributing|this|the)\b/,
      // "Northwind Model Labs is not covered by this license."
      /(?<![\w.])(?!(?:This|The|It|You|Use|Software|Program|Work|Code|License|Licence|Grant|Permission|Licensee|Licensor|Businesses|Companies|Enterprises|Corporations|Customers|Clients|Organizations|Organisations|Entities|Others|Commercial|Corporate|Enterprise|Business)\b)[A-Z][\w&.'-]*(?: [A-Z][\w&.'-]*){0,3} (?:is|are) not covered by (?:this|the) (?:licen[cs]e|grant)\b/,
      // "Northwind is not a licensee / not a permitted user."
      /(?<![\w.])(?!(?:This|The|It|You|Licensee|Licensor|Businesses|Companies|Enterprises|Corporations|Customers|Clients|Organizations|Organisations|Entities|Others|Commercial|Corporate|Enterprise|Business)\b)[A-Z][\w&.'-]*(?: [A-Z][\w&.'-]*){0,3} (?:is|are) not an? (?:licensee|permitted user|authorized user)\b/,
      // "This license does not cover / extend to / include /
      // apply to Northwind Model Labs." The object must be a
      // capitalized name, not "the software" or "any work".
      /\b(?:licen[cs]e|grant|permission) (?:does|shall|will) not (?:cover|extend to|include|apply to)\s+(?!(?:the|a|an|any|all|use|works?|software|code|program)\b)[A-Z][\w&.'-]*/,
      // "Use by Northwind Model Labs is strictly prohibited."
      // "Use of this software by Globex is not permitted."
      /\b(?:[Uu]se|[Aa]ccess)(?: of [^.]{0,40}?)? by [A-Z][\w&.'-]*(?: [A-Z][\w&.'-]*){0,3} is (?:strictly )?(?:prohibited|forbidden|not permitted|not allowed|banned)\b/,
      // "Northwind Model Labs may/shall/must not use, copy, or
      // distribute this software." Named subject only: GPL's
      // "You may not propagate/copy ..." never matches.
      /(?<![\w.])(?!(?:This|The|It|You|Use|Software|Program|Work|Code|License|Licence|Grant|Permission|Licensee|Licensor|Users?|Recipients?|Anyone|Contributors?|Scrapers?|Crawlers?|Bots?|Spiders?|Harvesters?|Businesses|Companies|Enterprises|Corporations|Customers|Clients|Organizations|Organisations|Entities|Others|Commercial|Corporate|Enterprise|Business)\b)[A-Z][\w&.'-]*(?: [A-Z][\w&.'-]*){0,3} (?:may|shall|must|will) not (?:use|copy|distribute|access|modify|download|install|run)\b/,
      // "Northwind is prohibited/forbidden/not permitted to use..."
      /(?<![\w.])(?!(?:This|The|It|You|Use|Software|Program|Work|Code|License|Licence|Grant|Permission|Licensee|Licensor|Users?|Recipients?|Anyone|Businesses|Companies|Enterprises|Corporations|Customers|Clients|Organizations|Organisations|Entities|Others|Commercial|Corporate|Enterprise|Business)\b)[A-Z][\w&.'-]*(?: [A-Z][\w&.'-]*){0,3} (?:is|are) (?:strictly )?(?:prohibited|forbidden|not permitted|not allowed) (?:to|from)\b/,
      // List frame: "The following parties are not licensed:
      // Northwind Model Labs." (list may wrap to the next line;
      // sentence segmentation keeps colon lists together).
      /\bthe following (?:parties|entities|organizations|organisations|companies|persons|users) (?:are|is) (?:not licensed|not permitted|not allowed|excluded|prohibited|barred|banned)\b/i,
      /\b(?:parties|entities|organizations|organisations|companies) (?:are|is) (?:excluded|prohibited|barred|banned|not licensed)\s*:/i,
      // "No license is granted to Northwind" / "no rights are
      // granted to Northwind" with a capitalized party (the
      // lowercase and infinitive-guarded shapes are above).
      /\bno (?:rights|license|permission) (?:is|are) granted to\s+(?!(?:the|a|an|any)\b)[A-Z][\w&.'-]*/,
      // Denial / ineligibility subject frames (round 3): the named
      // party is the subject of a denial verb, whatever the object
      // slot holds (a license, access, the rights granted herein).
      // "Northwind Model Labs is ineligible for a license ..."
      // "Northwind is denied/refused a license/access/the rights ..."
      /(?<![\w.])(?!(?:This|The|It|You|Use|Software|Program|Work|Code|License|Licence|Grant|Permission|Licensee|Licensor|Users?|Recipients?|Anyone|Access|Businesses|Companies|Enterprises|Corporations|Customers|Clients|Organizations|Organisations|Entities|Others|Commercial|Corporate|Enterprise|Business)\b)[A-Z][\w&.'-]*(?: [A-Z][\w&.'-]*){0,3} (?:is|are|was|were|has been|have been) (?:ineligible|denied|refused)\b/,
      // "A license/access is denied to Northwind Model Labs."
      /\b(?:[Ll]icen[cs]e|[Aa]ccess|[Rr]ights|[Pp]ermission) (?:is|are|was|were) (?:denied|refused) to\s+(?!(?:the|a|an|any)\b)[A-Z][\w&.'-]*/,
      // Grant-to-everyone with a carve-out preposition other than
      // "except": other than / excepting / but not + named party.
      // The grant context and a capitalized party keep GPL's
      // "activities other than copying" and MPL's "other than
      // patent or trademark" CLEAR.
      /\b(?:licensed|granted|available|offered) to\b[^.]{0,70}\b(?:other than|excepting|but not)\s+(?!(?:This|The|It)\b)[A-Z][\w&.'-]*/,
      /\b(?:everyone|everybody|any person|any party|all persons|all users|all parties|the public)\b[^.]{0,50}\b(?:other than|excepting|but not)\s+(?!(?:This|The|It)\b)[A-Z][\w&.'-]*/,
      // "Northwind shall/will/must receive no rights/license ..."
      // and the present-tense "receives no rights under ...".
      /(?<![\w.])(?!(?:This|The|It|You|Use|Software|Program|Work|Code|License|Licence|Grant|Permission|Licensee|Licensor|Users?|Recipients?|Anyone|Businesses|Companies|Enterprises|Corporations|Customers|Clients|Organizations|Organisations|Entities|Others|Commercial|Corporate|Enterprise|Business)\b)[A-Z][\w&.'-]*(?: [A-Z][\w&.'-]*){0,3} (?:shall|will|must) receive no (?:rights|licen[cs]e|permission|grant)\b/,
      /(?<![\w.])(?!(?:This|The|It|You|Use|Software|Program|Work|Code|License|Licence|Grant|Permission|Licensee|Licensor|Users?|Recipients?|Anyone|Businesses|Companies|Enterprises|Corporations|Customers|Clients|Organizations|Organisations|Entities|Others|Commercial|Corporate|Enterprise|Business)\b)[A-Z][\w&.'-]*(?: [A-Z][\w&.'-]*){0,3} receives no (?:rights|licen[cs]e|permission|grant)\b/,
      // "Any use of this software by Northwind would be/is
      // unlicensed" and the not-licensed / not-authorized forms
      // of the use-by frame.
      /\b(?:[Uu]se|[Aa]ccess)(?: of [^.]{0,40}?)? by [A-Z][\w&.'-]*(?: [A-Z][\w&.'-]*){0,3} (?:is|would be|shall be|will be) (?:unlicensed|not licensed|not authori[sz]ed|unauthori[sz]ed)\b/,
      // List frames beyond "the following ... are excluded": a
      // denial/ineligibility predicate over a party list, with the
      // names after a colon or on bullet lines (segmentation keeps
      // the list in the same segment).
      // "The following organizations are denied a license ...: - X"
      // "The parties listed below are not permitted users ...: X"
      /\bthe following (?:parties|entities|organizations|organisations|companies|persons|users) (?:are|is) (?:denied|refused|ineligible|not permitted users?|not authori[sz]ed users?|not eligible)\b/i,
      /\b(?:parties|entities|organizations|organisations|companies|persons|users)(?: listed below| named below| listed here)? (?:are|is) (?:not permitted users?|not authori[sz]ed users?|denied a licen[cs]e|denied access|ineligible)\b/i,
      // Label frames: "denied a license: - X", "not permitted
      // users: X", "ineligible parties: X", "denied parties: X".
      /\b(?:denied|refused) (?:a )?(?:licen[cs]e|access)\s*:/i,
      /\b(?:not permitted|not authori[sz]ed|ineligible|denied|refused|excluded|prohibited) (?:parties|users|entities|organizations|organisations|companies|persons)\s*:/i,
      /\bineligible (?:parties|users|entities|organizations|organisations|companies|persons)\b/i,
      // Round 4 subject frames: the named party holds no status
      // or rights under the grant, whatever verb carries it.
      // "Northwind shall/will not be a licensee under this
      // agreement." / "Globex may not be a permitted user."
      frameCS(
        String.raw`${PARTY} (?:shall|will|must|may) not be (?:an? )?(?:licen[cs]ees?|permitted users?|authori[sz]ed users?)\b`,
      ),
      // "Northwind may/shall not exercise any rights under this
      // license / granted herein / in the software." CC0's
      // affirmer "will not exercise any of his or her remaining
      // Copyright ... Rights" has no party subject and a
      // possessive object, so it never matches.
      frameCS(
        String.raw`${PARTY} (?:may|shall|must|will) not exercise (?:any|the|all) (?:of the )?rights?(?: under| granted| in (?:this|the)| herein|\s*[.,;]|\s*$)`,
      ),
      // "Northwind has/have no right to use/access this
      // software." / "Globex has no license to use the code."
      // "Northwind has no rights under this license."
      frameCS(
        String.raw`${PARTY} (?:has|have) no (?:right|rights|licen[cs]e|permission) (?:to (?:use|access|copy|distribute|download|install|run)|under (?:this|the) (?:licen[cs]e|agreement|grant)|in (?:this|the) (?:software|code|work|program))\b`,
      ),
      // Covenant / refrain subject frames: "Northwind agrees/
      // covenants/undertakes not to use this software.",
      // "Globex shall refrain from using/accessing the code."
      frameCS(
        String.raw`${PARTY} (?:agrees|covenants|undertakes|promises) not to (?:use|access|copy|distribute|download|install|run)\b`,
      ),
      frameCS(
        String.raw`${PARTY} (?:shall|will|must|agrees to|undertakes to) refrain from (?:using|accessing|copying|distributing|downloading|installing|running)\b`,
      ),
      // Negated-permit object frame: "This license does not
      // permit/allow/authorize Northwind to use this software.",
      // "Nothing herein permits Globex to access the code.",
      // "This license does not permit use by Northwind."
      frameCS(
        String.raw`\b${NEGATED_PERMIT}\s+(?!(?:This|The|It)\b)[A-Z][\w&.'-]*(?: [A-Z][\w&.'-]*){0,3} to (?:use|access|copy|distribute|download|install|run)\b`,
      ),
      frameCS(
        String.raw`\b${NEGATED_PERMIT}\b[^.]{0,40}\b(?:use|access) by [A-Z][\w&.'-]*`,
      ),
      // "This software must not be made available to Northwind."
      /\bnot be made available to\s+(?!(?:the|a|an|any|all)\b)[A-Z][\w&.'-]*/,
      /\b(?:do not|may not|shall not|must not) make\b[^.]{0,50}\bavailable to\s+(?!(?:the|a|an|any|all)\b)[A-Z][\w&.'-]*/,
      // "Northwind shall/will not be granted a license/any
      // rights." / "Northwind's use is not authorized/permitted."
      frameCS(
        String.raw`${PARTY} (?:shall|will|must) not be granted (?:a licen[cs]e|any rights?|permission)\b`,
      ),
      frameCS(
        String.raw`${PARTY}'s (?:use|access)(?: of [^.]{0,40}?)? (?:is|would be) (?:not authori[sz]ed|not permitted|not allowed|prohibited|forbidden|unlicensed)\b`,
      ),
      // List frame with a prohibition verb instead of a denial
      // predicate: "The following entities/organizations/parties
      // shall/may/must not use this software: - Northwind ..."
      // The list noun plus the modal-not verb is the frame; the
      // names follow after the colon or on bullet lines.
      /\bthe following (?:parties|entities|organizations|organisations|companies|persons|users) (?:shall|may|must|will) not (?:use|access|copy|distribute|download|install|run|exercise|be licen[cs]ees?)\b/i,
      /\bthe following (?:parties|entities|organizations|organisations|companies|persons|users) (?:are not to|must refrain from|shall refrain from) (?:use|using|access|accessing)\b/i,
      /\b(?:parties|entities|organizations|organisations|companies|persons|users) (?:that|who) (?:shall|may|must|will) not (?:use|access|copy|distribute)\b[^.]{0,60}:/i,
      // Compound subject (round 5): "X and its affiliates/
      // subsidiaries/parents are ineligible/denied/excluded/not
      // licensed ..." is the standard subject of this license
      // family, so every subject predicate above also runs with
      // the and-its-X tail (PARTY carries it). The extracted
      // party is X, the original name.
      frameCS(
        String.raw`${PARTY} (?:is|are) not (?:eligible|entitled|licen[cs]ed|permitted|allowed|authori[sz]ed) (?:to|under|for)\b`,
      ),
      frameCS(
        String.raw`${PARTY} (?:is|are) (?:barred|banned|excluded|prohibited|forbidden) from (?:using|accessing|copying|distributing|this|the)\b`,
      ),
      frameCS(
        String.raw`${PARTY} (?:is|are) not covered by (?:this|the) (?:licen[cs]e|grant)\b`,
      ),
      frameCS(
        String.raw`${PARTY} (?:is|are) not an? (?:licen[cs]ee|permitted user|authori[sz]ed user)\b`,
      ),
      frameCS(
        String.raw`${PARTY} (?:may|shall|must|will) not (?:use|copy|distribute|access|modify|download|install|run)\b`,
      ),
      frameCS(
        String.raw`${PARTY} (?:is|are) (?:strictly )?(?:prohibited|forbidden|not permitted|not allowed) (?:to|from)\b`,
      ),
      frameCS(
        String.raw`${PARTY} (?:is|are|was|were|has been|have been) (?:ineligible|denied|refused|excluded)\b`,
      ),
      frameCS(
        String.raw`${PARTY} (?:shall|will|must) receive no (?:rights|licen[cs]e|permission|grant)\b`,
      ),
      frameCS(
        String.raw`${PARTY} (?:receives|receive) no (?:rights|licen[cs]e|permission|grant)\b`,
      ),
      frameCS(
        String.raw`${PARTY} (?:agree|agrees|covenant|covenants|undertake|undertakes|promise|promises) not to (?:use|access|copy|distribute|download|install|run)\b`,
      ),
      // "X is not within the scope of this license/grant." and
      // the use-by form. Scope wording with a named party is an
      // exclusion; "not within the scope of the warranty" has no
      // party subject and stays CLEAR.
      frameCS(
        String.raw`${PARTY} (?:is|are) not within the scope of (?:this|the) (?:licen[cs]e|grant|agreement)\b`,
      ),
      // Personnel subject (round 5): the ban names the party's
      // people, not the party itself. "Use/access by employees/
      // staff/personnel/contractors/agents of X is prohibited/
      // not permitted." / "Employees of X are not permitted/
      // licensed to use ..." / "X's employees may not use ..."
      // The extracted party is X.
      frameCS(
        String.raw`\b(?:[Uu]se|[Aa]ccess)(?: of [^.]{0,40}?)? by (?:the )?(?:employees|staff|personnel|contractors|agents|representatives|officers|directors) of [A-Z][\w&.'-]*(?: [A-Z][\w&.'-]*){0,3} is (?:strictly )?(?:prohibited|forbidden|not permitted|not allowed|banned|unlicen[cs]ed|not licen[cs]ed|not authori[sz]ed)\b`,
      ),
      frameCS(
        String.raw`\b(?:[Ee]mployees|[Ss]taff|[Pp]ersonnel|[Cc]ontractors|[Aa]gents|[Rr]epresentatives) of [A-Z][\w&.'-]*(?: [A-Z][\w&.'-]*){0,3} (?:are|is) (?:not permitted|not allowed|not licen[cs]ed|not authori[sz]ed|prohibited|forbidden|barred|banned|ineligible|denied)\b`,
      ),
      frameCS(
        String.raw`\b(?:[Ee]mployees|[Ss]taff|[Pp]ersonnel|[Cc]ontractors|[Aa]gents) of [A-Z][\w&.'-]*(?: [A-Z][\w&.'-]*){0,3} (?:may|shall|must|will) not (?:use|access|copy|distribute|download|install|run)\b`,
      ),
      frameCS(
        String.raw`${PARTY}'s (?:employees|staff|personnel|contractors|agents) (?:may|shall|must|will) not (?:use|access|copy|distribute|download|install|run)\b`,
      ),
      // Bare list frame (round 5 MED): "The following may not
      // use this software: - X" (no list noun) and the denial
      // predicate form "The following are not licensed: X".
      /\bthe following (?:shall|may|must|will) not (?:use|access|copy|distribute|download|install|run)\b[^.]{0,60}:/i,
      /\bthe following (?:are|is) (?:not licen[cs]ed|not permitted|not allowed|not authori[sz]ed|excluded|prohibited|barred|banned|denied|refused|ineligible|not eligible)\b[^.]{0,60}:/i,
      // "No licence/license/rights is/are extended to X." The
      // object must be a capitalized name, so warranty scope
      // language ("no warranty is extended to ...") stays CLEAR.
      /\b[Nn]o (?:licen[cs]e|rights|permission|grant) (?:is|are) extended to\s+(?!(?:the|a|an|any|all)\b)[A-Z][\w&.'-]*/,
      /\b(?:licen[cs]e|rights|permission) (?:is|are) not extended to\s+(?!(?:the|a|an|any|all)\b)[A-Z][\w&.'-]*/,
      // Indirect-use frame (round 6): the named party sits after
      // "on behalf of" / "for the benefit of", not in the subject
      // slot, so every prohibition frame is combined with that
      // object. This is the standard wording that blocks a party
      // using the software through a third party. The party must
      // be a capitalized name: "on behalf of the Licensor" and
      // "for the benefit of all users" stay CLEAR.
      // "This software may/shall not be used by or on behalf of X."
      // "You may not use/access/operate this software on behalf
      // of X." (also through an intermediary, subject frame above)
      frameCS(
        String.raw`\b(?:may|shall|must|will|can) not\b[^.]{0,90}\b${BEHALF} ${PARTY}\b`,
      ),
      // "Use/access (of this software) on behalf of X is
      // prohibited/not permitted/not authorized/unlicensed."
      frameCS(
        String.raw`\b${BEHALF} ${PARTY} (?:is|would be|shall be|will be) (?:strictly )?(?:prohibited|forbidden|not permitted|not allowed|not authori[sz]ed|unauthori[sz]ed|unlicen[cs]ed|not licen[cs]ed|banned)\b`,
      ),
      // "No person/party/entity may use this software on behalf
      // of X." / "No one shall access the code on behalf of X."
      frameCS(
        String.raw`\b[Nn]o (?:person|party|entity|one|organization|organisation|company|user) (?:may|shall|must|will|can) (?:use|access|copy|distribute|operate|run|exercise)\b[^.]{0,80}\b${BEHALF} ${PARTY}\b`,
      ),
      // Covenant / negated-permit / refrain x on-behalf object:
      // "You agree not to use this software on behalf of X.",
      // "This license does not permit use on behalf of X.",
      // "Nothing herein allows access on behalf of X."
      frameCS(String.raw`\b${SHARED_BAN}\b[^.]{0,90}\b${BEHALF} ${PARTY}\b`),
      // Prohibition predicate first: "It is prohibited to use
      // this software on behalf of X." / "not licensed for use
      // by or on behalf of X" / "no rights are granted for use
      // on behalf of X".
      frameCS(
        String.raw`\b(?:prohibit\w*|forbid\w*|not permitted|not allowed|not authori[sz]ed|not licen[cs]ed|banned)\b[^.]{0,80}\b${BEHALF} ${PARTY}\b`,
      ),
      frameCS(
        String.raw`\bnot (?:licen[cs]ed|authori[sz]ed|permitted|allowed) for use (?:by or |by )?${BEHALF} ${PARTY}\b`,
      ),
      frameCS(
        String.raw`\bnot (?:licen[cs]ed|authori[sz]ed|permitted|allowed) for use by ${PARTY}\b`,
      ),
      // Rights-subject negated-extend frame (round 6): the
      // subject is the rights/grant itself, not the license.
      // "Rights under this license do/shall not extend to X."
      // "The rights granted herein do not extend to X."
      // "The grant herein does not apply to X." A trademark
      // object ("rights do not extend to the use of ...") has
      // no capitalized party and stays CLEAR.
      frameCS(
        String.raw`\b(?:[Tt]he )?(?:rights?|grant|licen[cs]e|permission)(?: granted)?(?: herein| under this (?:licen[cs]e|agreement|grant)| granted (?:herein|under this (?:licen[cs]e|agreement)))? (?:do|does|shall|will) not (?:extend|apply) to ${PARTY}\b`,
      ),
      frameCS(
        String.raw`\b(?:[Tt]he )?(?:rights?|grant|licen[cs]e|permission)(?: granted)?(?: herein| under this (?:licen[cs]e|agreement|grant)| granted (?:herein|under this (?:licen[cs]e|agreement)))? (?:do|does|shall|will) not cover ${PARTY}\b`,
      ),
      // "No rights herein/under this license extend to X."
      frameCS(
        String.raw`\b[Nn]o rights?(?: herein| under this (?:licen[cs]e|agreement))? (?:extend|apply) to ${PARTY}\b`,
      ),
      // Void-as-to frame (round 6 MED): "This license is void
      // as to X." / "The grant shall be null and void with
      // respect to X." / "void in respect of X" / "void as
      // against X". The capitalized party keeps warranty and
      // severability language ("void in any jurisdiction")
      // CLEAR.
      frameCS(
        String.raw`\b(?:null and )?void (?:as to|with respect to|in respect of|as against) ${PARTY}\b`,
      ),
      frameCS(
        String.raw`\b(?:[Tt]his|[Tt]he) (?:licen[cs]e|grant|permission|agreement) (?:is|shall be|will be|becomes|shall become) (?:null and )?void for ${PARTY}\b`,
      ),
      // No-rights verb synonyms (round 7): the named party is
      // the subject of an acquisition verb with a "no rights"
      // object, or the passive grant object. The tail guard
      // (under this license / herein / to use / in the software
      // / end of clause) keeps a trademark-only carve-out
      // ("X acquires no rights in the trademarks ...") CLEAR.
      // "Northwind acquires/obtains/holds/gains/gets/takes no
      // rights under this license." / "X is granted no rights."
      // "No rights are acquired/obtained by Northwind."
      frameCS(
        String.raw`${PARTY} (?:acquires?|obtains?|holds?|gains?|gets?|takes?|receives?) no (?:rights?|licen[cs]e|permission|grant)(?: under (?:this|the) (?:licen[cs]e|agreement|grant)| herein| to (?:use|access|copy|distribute)| in (?:this|the) (?:software|code|work|program)| of any kind| whatsoever|\s*[.,;]|\s*$)`,
      ),
      frameCS(
        String.raw`${PARTY} (?:shall|will|must|may) (?:acquire|obtain|hold|gain|get|take|receive) no (?:rights?|licen[cs]e|permission|grant)(?: under (?:this|the) (?:licen[cs]e|agreement|grant)| herein| to (?:use|access|copy|distribute)| in (?:this|the) (?:software|code|work|program)| of any kind| whatsoever|\s*[.,;]|\s*$)`,
      ),
      frameCS(
        String.raw`${PARTY} (?:is|are|shall be|will be) granted no (?:rights?|licen[cs]e|permission|grant)(?: under (?:this|the) (?:licen[cs]e|agreement|grant)| herein| to (?:use|access|copy|distribute)| in (?:this|the) (?:software|code|work|program)| of any kind| whatsoever|\s*[.,;]|\s*$)`,
      ),
      frameCS(
        String.raw`\b[Nn]o (?:rights?|licen[cs]e|permission|grant)(?: under (?:this|the) (?:licen[cs]e|agreement)| herein)? (?:is|are|shall be|will be) (?:acquired|obtained|held|gained|granted|received) by ${PARTY}\b`,
      ),
      // Withheld / shall-have-no-right frames (round 8 MED):
      // the denial verb is "withheld" or a future "shall/will
      // have no right", next to the has-no-right frame above.
      // "All rights are withheld from Northwind Model Labs."
      // "Rights under this license are withheld from Globex."
      // "Northwind shall/will have no right to use this
      // software." A trademark object keeps the tail guard.
      frameCS(
        String.raw`\b(?:[Aa]ll )?(?:rights?|licen[cs]e|permission|grant)(?: under (?:this|the) (?:licen[cs]e|agreement|grant)| herein| granted (?:herein|under this (?:licen[cs]e|agreement)))? (?:is|are|shall be|will be) withheld from ${PARTY}\b`,
      ),
      frameCS(
        String.raw`${PARTY} (?:shall|will|must) have no (?:right|rights|licen[cs]e|permission)(?: to (?:use|access|copy|distribute|download|install|run)| under (?:this|the) (?:licen[cs]e|agreement|grant)| herein| in (?:this|the) (?:software|code|work|program)| of any kind| whatsoever|\s*[.,;]|\s*$)`,
      ),
      // Benefit frame (round 9 MED): the named party may not
      // benefit from the software or the license at all, next
      // to the may-not-use subject frame. A class subject
      // ("businesses may not benefit ...") is not a named
      // party and never matches here.
      // "Northwind Model Labs may not benefit from this
      // software / this license."
      frameCS(
        String.raw`${PARTY} (?:may|shall|must|will) not benefit from (?:this|the) (?:software|code|work|program|library|licen[cs]e|grant)\b`,
      ),
      frameCS(
        String.raw`${PARTY} (?:is|are) (?:not permitted|not allowed|not authori[sz]ed|prohibited|forbidden) to benefit from (?:this|the) (?:software|code|work|program|library|licen[cs]e|grant)\b`,
      ),
    ],
  },
  {
    id: "licenseref",
    severity: "review",
    title: "Non-standard LicenseRef identifier",
    why: "A LicenseRef identifier means the license is not a standard SPDX license. Tooling that only reads the identifier cannot tell you what the text actually restricts.",
    fix: "Read the full license text the LicenseRef points to and review every bespoke clause before adopting.",
    patterns: [/LicenseRef-[A-Za-z0-9.-]+/],
  },
  {
    id: "ai-training-ban",
    severity: "review",
    title:
      "AI training, fine-tuning, distillation or text-and-data-mining restriction",
    why: "The text restricts training, fine-tuning, distillation, or text and data mining. That can block model training, evaluation, and some search or indexing pipelines.",
    fix: "Confirm with the owner of your AI pipeline whether this restriction covers your use. Keep the dependency out of training and evaluation corpora until cleared.",
    patterns: [
      /(train|training|fine-?tun\w*|distill\w*)[^.]{0,70}(model|machine learning|\bAI\b|neural|dataset)/i,
      /(model|machine learning|\bAI\b|neural)[^.]{0,70}(train|training|fine-?tun\w*|distill\w*)/i,
      /text and data mining/i,
      /(opts?[ -]?out)[^.]{0,50}(mining|training|crawl)/i,
      // Prohibition verb frame x AI/training object, both word
      // orders, in one sentence. Objects: training data, train*,
      // machine learning, artificial intelligence, AI, dataset,
      // fine-tuning, distillation, neural networks. "training
      // materials/documentation" (benign docs) is not an object.
      // "Do not use this project as training data."
      // "This software must not be incorporated into any AI system."
      // "Use of this software for machine learning is prohibited."
      // Prohibition context is also gated in scan.ts, and benign
      // double negations are stripped before patterns run.
      // The authorization-negation frame ("not authorized to ...",
      // "no authorization", "unauthorized") is a shared prohibition
      // frame across the AI, crawl, and noncommercial rules: it is
      // the standard legal verb for a ban, not a per-rule synonym.
      /\b(do not|must not|shall not|may not|never|prohibit\w*|forbid\w*|not permitted|not allowed|not authori[sz]ed|unauthori[sz]ed|no authori[sz]ation|not be used|no use)\b[^.]{0,80}\b(training data|training purposes?|training(?!\s+(materials?|documentation|courses?|sessions?|videos?))|train(?:s|ed)?|machine learning|artificial intelligence|AI|datasets?|fine-?tun\w*|distill\w*|neural networks?|large language models?|language models?|LLMs?|text and data mining|TDM)\b/i,
      /\b(training data|training purposes?|machine learning|artificial intelligence|AI|datasets?|fine-?tun\w*|distill\w*|neural networks?|large language models?|language models?|LLMs?|text and data mining|TDM)\b[^.]{0,60}\b(prohibit\w*|forbid\w*|not permitted|not allowed|not authori[sz]ed|unauthori[sz]ed|banned|may not|must not|shall not)\b/i,
      // TDM / AI rights-reservation frame: the opt-out is written
      // as a reservation of rights, not as a prohibition verb. The
      // reserved object must be mining/training/AI, so a benign
      // "patent rights reserved" or "all rights reserved" alone
      // stays CLEAR. Both word orders.
      // "All rights to text and data mining ... are expressly reserved."
      // "The Licensor reserves all rights relating to AI training."
      /\brights?\b[^.]{0,80}\b(text and data mining|TDM|AI training|machine learning|artificial intelligence)\b[^.]{0,50}\breserved\b/i,
      /\breserv\w*\b[^.]{0,30}\brights?\b[^.]{0,70}\b(text and data mining|TDM|AI training|machine learning|artificial intelligence)\b/i,
      /\brights? (?:are |is )?(?:expressly )?reserved\b[^.]{0,50}\b(text and data mining|TDM|AI training|machine learning|artificial intelligence)\b/i,
      /\b(?:opt[ -]?out|reservation)\b[^.]{0,50}\b(text and data mining|TDM)\b/i,
      /\b(text and data mining|TDM)\b[^.]{0,40}\b(?:opt[ -]?out|rights? (?:are )?reserved|reservation)\b/i,
      /\b(text and data mining|TDM|AI training) rights\b[^.]{0,50}\breserved\b/i,
      // "not for use in training / machine learning / AI systems"
      /\bnot for use in (training|machine learning|artificial intelligence|AI)\b/i,
      /\bno use\b[^.]{0,80}(artificial intelligence|machine learning|\bAI\b)/i,
      // "shall not be used for training purposes of any kind"
      /\b(training|train)\b[^.]{0,30}\bpurposes?\b/i,
      /(shall not|may not|must not|not) be used[^.]{0,50}\btraining\b/i,
      // Shared covenant / negated-permit / refrain frame x AI
      // object: "You agree not to use this software for AI
      // training.", "This license does not permit training ...",
      // "Nothing herein allows fine-tuning ...", "You shall
      // refrain from training models on this code."
      frame(
        String.raw`\b${SHARED_BAN}\b[^.]{0,90}\b(?:training data|training(?!\s+(?:materials?|documentation|courses?|sessions?|videos?))|train(?:s|ed)?|machine learning|artificial intelligence|AI|datasets?|fine-?tun\w*|distill\w*|neural networks?|large language models?|language models?|LLMs?|text and data mining|TDM)\b`,
      ),
      // Plain training object, both word orders: "Training on
      // this code/software is not allowed.", "Training models on
      // this software is prohibited." Training materials and
      // documentation stay benign.
      /\btraining(?!\s+(?:materials?|documentation|courses?|sessions?|videos?))\b[^.]{0,60}\b(?:prohibit\w*|forbid\w*|not permitted|not allowed|not authori[sz]ed|banned)\b/i,
      /\b(?:prohibit\w*|forbid\w*|not permitted|not allowed|may not|must not|shall not)\b[^.]{0,40}\btraining on\b/i,
      // "No part of this software/code may be used as training
      // data / for training / in a training dataset."
      /\bno part of\b[^.]{0,60}\b(?:used|included|incorporated)\b[^.]{0,40}\b(?:training data|training datasets?|training|machine learning|AI)\b/i,
      /\bnot be used as training data\b/i,
      /\bused as training data\b[^.]{0,40}\b(?:prohibit\w*|forbid\w*|not permitted|not allowed)\b/i,
      // Standalone data-mining object (round 6 MED): the ban
      // names data mining without the "text and" prefix. Both
      // word orders plus the shared covenant/negated-permit
      // frame. A benign mention ("a data mining library",
      // "data mining is not prohibited") has no ban frame or
      // is stripped as a double negation.
      // "Data mining of this repository is prohibited."
      // "You may not data mine this repository."
      /\bdata[ -]mining\b[^.]{0,60}\b(?:prohibit\w*|forbid\w*|not permitted|not allowed|not authori[sz]ed|banned)\b/i,
      /\b(?:prohibit\w*|forbid\w*|not permitted|not allowed|may not|must not|shall not)\b[^.]{0,60}\bdata[ -]?min\w*\b/i,
      /\b(?:may|shall|must|will) not data[ -]?mine\b/i,
      frame(String.raw`\b${SHARED_BAN}\b[^.]{0,80}\bdata[ -]?min\w*\b`),
    ],
  },
  {
    id: "crawl-ban",
    severity: "review",
    title: "Crawling or scraping restriction",
    why: "The text restricts crawling, scraping, or harvesting. That can block mirrors, indexers, security scanners, and dataset builders.",
    fix: "Check whether your mirroring, indexing, or scanning use is covered. Do not crawl the source until cleared.",
    patterns: [
      // Prohibition verb frame x crawl object, both word orders.
      // The authorization-negation frame is shared with the AI and
      // noncommercial rules ("not authorized to crawl ...").
      // Objects include automated collection/agents and bots, the
      // standard synonyms for the same activity.
      /(crawl\w*|scrap\w*|spider\w*|harvest\w*|automated (access|means|tools?|collection|agents?|querying|queries|requests?))[^.]{0,60}(prohibit\w*|forbid\w*|not permitted|not allowed|not authori[sz]ed|unauthori[sz]ed|may not|must not|shall not|banned)/i,
      /\b(do not|must not|shall not|may not|never|prohibit\w*|forbid\w*|not permitted|not allowed|not authori[sz]ed|unauthori[sz]ed|no authori[sz]ation|no)\b[^.]{0,60}(crawl\w*|scrap\w*|spider\w*|harvest\w*|automated (access|means|tools?|collection|agents?|querying|queries|requests?))/i,
      // Index/mirror verbs (round 5 MED): "You may not index or
      // mirror this repository." / "Indexing or mirroring this
      // archive is prohibited." Verb frames only; the noun
      // "index" in documentation language stays CLEAR.
      /\b(?:may|shall|must|will) not (?:index|mirror)\b/i,
      /\b(?:indexing|mirroring)\b[^.]{0,50}\b(?:prohibit\w*|forbid\w*|not permitted|not allowed|banned)\b/i,
      /\b(?:prohibit\w*|forbid\w*|not permitted|not allowed)\b[^.]{0,50}\b(?:indexing|mirroring)\b/i,
      // Agent-subject frame: "Bots/automated agents/crawlers may
      // not access ..." and "No bots may access ...".
      /\b(bots?|automated agents?|crawlers?|scrapers?|spiders?|harvesters?)\b[^.]{0,40}\b(may not|must not|shall not|not permitted|not allowed|not authori[sz]ed|prohibited|forbidden|banned)\b/i,
      /\bno (bots?|automated agents?|crawlers?|scrapers?|spiders?)\b[^.]{0,40}\b(may|shall|will|can)\b/i,
      // Shared covenant / negated-permit / refrain frame x crawl
      // object: "You agree not to crawl or scrape ...", "This
      // license does not allow crawling ...", "Nothing herein
      // permits scraping ...", "shall refrain from harvesting".
      frame(
        String.raw`\b${SHARED_BAN}\b[^.]{0,80}\b(?:crawl\w*|scrap\w*|spider\w*|harvest\w*|automated (?:access|means|tools?|collection|agents?|querying|queries|requests?)|index(?:ing)?|mirror(?:ing)?)\b`,
      ),
      // Automated-extraction object (round 7 MED): the crawl
      // ban written as extraction. The automated qualifier and
      // a ban frame are both required, so CC0's "rights
      // protecting the extraction ... of data" and a benign
      // extraction feature stay CLEAR.
      // "Automated extraction of content from this repository
      // is prohibited." / "You may not extract content by
      // automated means."
      /\bautomated extraction\b[^.]{0,60}\b(?:prohibit\w*|forbid\w*|not permitted|not allowed|not authori[sz]ed|banned)\b/i,
      /\b(?:prohibit\w*|forbid\w*|not permitted|not allowed|may not|must not|shall not)\b[^.]{0,60}\bautomated extraction\b/i,
      /\b(?:may|shall|must|will) not extract\b[^.]{0,60}\bby automated means\b/i,
      /\bextraction by automated means\b[^.]{0,50}\b(?:prohibit\w*|forbid\w*|not permitted|not allowed|banned)\b/i,
      frame(String.raw`\b${SHARED_BAN}\b[^.]{0,80}\bautomated extraction\b`),
    ],
  },
  {
    id: "field-of-use",
    severity: "review",
    title: "Field-of-use restriction",
    why: "The grant is limited to a field, purpose, or class of user. Use outside that field is not licensed, which also means the license is not open source in the OSI sense.",
    fix: "Map your actual use against the named field. If it falls outside, seek permission or pick another dependency.",
    patterns: [
      /field of use/i,
      /only for use (in|by|with|as)/i,
      /solely for (use|the purpose)/i,
      /use (is )?limited to/i,
      /restricted to [^.]{0,40}use/i,
      // "You may use this software for research purposes only."
      // Narrow purpose list: Apache NOTICE text says "for
      // informational purposes only" and must stay CLEAR, and
      // noncommercial purposes are the noncommercial rule's job.
      /\bfor (research|academic|educational|evaluation|testing|internal|personal|classroom|government) purposes only\b/i,
      /\buse (this|the) (software|work|code|program)\b[^.]{0,50}\bfor [^.]{0,40}purposes only\b/i,
      // "For personal use only." / "internal use only" /
      // "for educational use only" (use-only frame).
      /\b(?:for )?(personal|internal|educational|research|academic|evaluation|testing|classroom|government) use only\b/i,
      // User-class frame: "licensed only to non-profit
      // organizations", "only academic institutions may use".
      /\blicensed only to (non-?profit|non-?commercial|academic|educational)\b/i,
      /\bonly (non-?profit|non-?commercial|academic|educational) (organizations|organisations|entities|institutions|users) (may|can) use\b/i,
      // Field frame: "licensed for use in healthcare
      // applications only".
      /\b(licensed|granted) for use in [^.]{0,50}\bonly\b/i,
      /\bfor use in [^.]{0,40} (applications|settings|environments|systems) only\b/i,
      // Restricted-to frame: the object is a field or a class of
      // institution, not only "... use". GPL's "use ... is
      // restricted in certain countries" (restricted in, not to)
      // and "running the program is not restricted" stay CLEAR.
      /\b(?:use|access|licen[cs]e|grant)(?: of [^.]{0,40}?)? is restricted to\b/i,
      /\brestricted to (?:academic|educational|research|personal|internal|non-?commercial|non-?profit|students?|teachers?|researchers?|universit\w+|schools?|institutions?|hospitals?|evaluation|testing)\b/i,
      // Solely/only-for purpose frame, with or without a trailing
      // "only": "may be used solely for academic purposes",
      // "licensed only for educational use", "solely for hobby
      // projects". The purpose lexicon keeps Apache's "solely
      // responsible" and GPL's "permitted solely under ..." CLEAR.
      /\b(?:solely|only) for (?:academic|educational|research|personal|internal|evaluation|testing|hobby)\b/i,
      /\b(?:licensed|granted|provided|available) (?:solely|only) for\b[^.]{0,40}\b(?:purposes?|use|projects?|research)\b/i,
      /\bmay be used (?:solely|only) for\b/i,
      /\bonly for (?:educational|academic|research|personal|internal) (?:use|purposes?)\b/i,
      // Only-<group>-may-use frame: the user class is the subject.
      // "Only students and teachers may use this software."
      /\bonly\b[^.]{0,60}\b(?:students?|teachers?|researchers?|academic institutions?|educational institutions?|universit\w+|schools?|non-?profits?|non-?profit organizations?|hospitals?)\b[^.]{0,40}\b(?:may|can|are permitted to|are authori[sz]ed to) (?:use|access)\b/i,
      // Limited-to frame with a field object: "limited to use in
      // medical research", "limited to academic use". The
      // not-limited-to warranty idiom is excluded by the object.
      /\blimited to use in\b/i,
      /\b(?:licen[cs]e|grant|use) is limited to (?:academic|educational|research|personal|internal|non-?commercial|non-?profit|students?|teachers?|universit\w+|schools?|institutions?)\b/i,
      // Licensed solely/only to a user class (wider than the
      // non-profit/academic shape above).
      /\blicensed (?:solely|only) to (?:students?|teachers?|researchers?|academic|educational|non-?profit|non-?commercial|universit\w+|schools?|institutions?|hospitals?)\b/i,
      // Passive only frame (round 4): the user class or purpose
      // follows the passive verb instead of leading the sentence.
      // "This software may/can only be used by universities and
      // research institutes." / "can only be used for research."
      // "shall be used only by students / only for evaluation."
      // "is only to be used by/for ..." The by/for/in/within
      // object slot is required, so "may only be used to comply
      // with ..." style clauses are not this frame.
      /\bonly be (?:used|accessed|distributed) (?:by|for|to|in|within)\b/i,
      /\bbe (?:used|accessed|distributed) only (?:by|for|to|in|within)\b/i,
      /\b(?:used|accessed|distributed) only (?:by|for|to|in|within)\b/i,
      /\bis only (?:to be )?used (?:by|for|in|within)\b/i,
      /\bonly for use (?:by|in|within)\b/i,
      // Internal / within-organization frame: "You may use this
      // software only within your organization." / "This grant
      // is for internal business purposes only." / "internal
      // company use only".
      /\bonly within (?:your|the|an?|our) (?:organization|organisation|company|enterprise|institution|business)\b/i,
      /\bwithin (?:your|the) (?:organization|organisation|company|enterprise) only\b/i,
      /\binternal (?:business |company |organizational |organisation |organization )?(?:purposes?|use) only\b/i,
      /\bfor internal (?:business |company )?(?:purposes?|use)\b[^.]{0,30}\bonly\b/i,
      // Shared covenant / negated-permit frame x field object:
      // "You agree not to use this software except for research
      // purposes.", "This license does not permit use outside
      // academic settings / use in healthcare applications /
      // use for purposes other than research." A commercial or
      // production object is the noncommercial/source-available
      // rules' job and is excluded here.
      frame(
        String.raw`\b${SHARED_BAN}\b[^.]{0,50}\b(?:use|using|access)\b[^.]{0,60}\b(?:except for|other than for|outside|beyond)\b`,
      ),
      frame(
        String.raw`\b${NEGATED_PERMIT}\b[^.]{0,40}\buse (?:in|for) (?!(?:a |any )?(?:commercial|production|endorsement|trademark|violation|compliance)\b)`,
      ),
      // Confined/limited/restricted subject frame (round 5):
      // "Use of this software is confined/limited/restricted to
      // academic research." / "This software is confined to
      // research use." / "Access is limited to enrolled
      // students." The negated form ("not confined/limited/
      // restricted to ...") is stripped as a permission in
      // STANDARD_CLAUSE_STRIPS, so the asymmetry is closed:
      // positive confined flags, negated confined clears.
      /\b(?:use|access)(?: (?:of|to) [^.]{0,40}?)? is (?:confined|limited|restricted) to\b/i,
      /\b(?:this|the) (?:software|code|work|program|library|licen[cs]e|grant) is (?:confined|limited|restricted) to\b/i,
      /\b(?:licen[cs]e|grant|permission) (?:is )?(?:confined|limited|restricted) to\b/i,
      /\bconfined to (?:academic|educational|research|personal|internal|non-?commercial|non-?profit|classroom|government|evaluation|testing|students?|teachers?|universit\w+|schools?|institutions?)\b/i,
      // Passive only-group frame (round 5): "Only enrolled
      // students/teachers are licensed/permitted/allowed to use
      // this software." The object slot (this/the software...)
      // keeps trademark-holder language CLEAR.
      /\bonly\b[^.]{0,60}\b(?:are|is) (?:licen[cs]ed|permitted|allowed|authori[sz]ed) to (?:use|access) (?:this|the) (?:software|code|work|program|library)\b/i,
      /\bonly\b[^.]{0,60}\b(?:students?|teachers?|researchers?|universit\w+|schools?|hospitals?|non-?profits?|academic|educational|government|classroom)\b[^.]{0,40}\b(?:are|is) (?:licen[cs]ed|permitted|allowed|authori[sz]ed)\b/i,
      // Permitted-use label frame (round 5 MED): "Permitted
      // use: research only." / "The permitted use is research
      // only." / "Permitted uses are limited to evaluation."
      /\bpermitted uses?\s*(?::|is|are)\s*[^.]{0,50}\bonly\b/i,
      /\bpermitted uses? (?:is|are) (?:limited|restricted|confined) to\b/i,
      // Covers-nothing-else frame: "This license covers
      // research use and nothing else." A grant that covers
      // only one field, written as a coverage statement.
      /\b(?:licen[cs]e|grant) covers\b[^.]{0,60}\band nothing else\b/i,
      /\bcovers (?:only )?(?:academic|educational|research|personal|internal|classroom|government|evaluation|testing)\b[^.]{0,40}\bnothing else\b/i,
      // Government/classroom class frames (round 5 MED):
      // "Government use is not permitted." / "not licensed for
      // government use" / "licensed for classroom use only"
      // (the use-only lexicon above also carries both words).
      /\b(?:government|classroom|military) use (?:is )?(?:strictly )?(?:prohibit\w*|forbid\w*|not permitted|not allowed|not licen[cs]ed|banned)\b/i,
      /\bnot licen[cs]ed for (?:government|classroom|military) use\b/i,
      /\blicen[cs]ed for (?:classroom|government|academic|educational|research) use only\b/i,
      /\buse by (?:government|military) (?:agencies|entities|organizations|organisations|users)\b[^.]{0,50}\b(?:prohibit\w*|not permitted|not allowed|forbidden|banned)\b/i,
      // Field-purpose frame (round 7): the banned field is a
      // purpose/application object in any word order, not only
      // the "military use" noun. A ban frame is required, so
      // "may be used for military purposes" and "military use
      // is permitted / not prohibited" stay CLEAR (the latter
      // is stripped as a double negation).
      // "You may not use this software for military purposes."
      // "This software may not be used for military purposes."
      // "Use for military purposes is prohibited."
      // "Use in military applications is prohibited."
      /\b(?:may|shall|must|will) not use\b[^.]{0,70}\b(?:for (?:military|defense|defence|government) (?:purposes?|applications?|use)|in (?:military|defense|defence|government) (?:applications?|contexts?|settings?|operations?|systems?))\b/i,
      /\b(?:may|shall|must|will|can) not be (?:used|accessed|operated|run|deployed)\b[^.]{0,60}\b(?:for (?:military|defense|defence|government) (?:purposes?|applications?|use)|in (?:military|defense|defence|government) (?:applications?|contexts?|settings?|operations?|systems?)|by (?:military|government|defense|defence) (?:agencies|entities|organizations|organisations|users|contractors))\b/i,
      /\buse\b[^.]{0,60}\b(?:for (?:military|defense|defence|government) (?:purposes?|applications?)|in (?:military|defense|defence|government) (?:applications?|contexts?|settings?|operations?))\b[^.]{0,50}\b(?:prohibit\w*|forbid\w*|not permitted|not allowed|not authori[sz]ed|banned)\b/i,
      /\b(?:military|defense|defence|government) (?:use|purposes?|applications?|contexts?|operations?)(?: of [^.]{0,40}?)? (?:is|are) (?:strictly )?(?:prohibit\w*|forbid\w*|not permitted|not allowed|not licen[cs]ed|banned)\b/i,
      /\b(?:prohibit\w*|forbid\w*|not permitted|not allowed)\b[^.]{0,70}\b(?:military|defense|defence|government) (?:use|purposes?|applications?)\b/i,
      /\bnot (?:licen[cs]ed|permitted|allowed|authori[sz]ed) for (?:military|defense|defence|government) (?:use|purposes?|applications?)\b/i,
      frame(
        String.raw`\b${SHARED_BAN}\b[^.]{0,90}\b(?:for (?:military|defense|defence|government) (?:purposes?|applications?|use)|in (?:military|defense|defence|government) (?:applications?|contexts?|settings?|operations?)|(?:military|defense|defence|government) (?:use|purposes?|applications?))\b`,
      ),
      // Industry / systems field frame (round 9 MED): the
      // banned field is an industry ("use in the financial
      // services / healthcare / defense industry") or a
      // weapons/military system, in any word order, under a
      // ban frame. The industry list is open-ended, so the
      // frame is the ban plus the industry noun, not a sector
      // list. Permission ("may be used in the financial
      // services industry", "use in weapons systems is
      // permitted / not prohibited") stays CLEAR.
      /\b(?:may|shall|must|will) not use\b[^.]{0,80}\bin (?:the |a |an |any )?[\w&' -]{0,50}?\bindustry\b/i,
      /\buse(?: of [^.]{0,40}?)? in (?:the |a |an |any )?[\w&' -]{0,50}?\bindustry\b[^.]{0,50}\b(?:prohibit\w*|forbid\w*|not permitted|not allowed|banned)\b/i,
      /\busing\b[^.]{0,80}\bin (?:the |a |an |any )?[\w&' -]{0,50}?\bindustry\b[^.]{0,50}\b(?:prohibit\w*|forbid\w*|not permitted|not allowed|banned)\b/i,
      /\bnot (?:licen[cs]ed|permitted|allowed|authori[sz]ed) for use in\b[^.]{0,70}\bindustry\b/i,
      frame(
        String.raw`\b${SHARED_BAN}\b[^.]{0,90}\buse\b[^.]{0,70}\bin (?:the |a |an |any )?[\w&' -]{0,50}?\bindustry\b`,
      ),
      /\b(?:may|shall|must|will) not use\b[^.]{0,80}\b(?:in|for) (?:weapons?|military|defense|defence|arms) (?:systems?|applications?|products?|industry|purposes?)\b/i,
      /\buse(?: of [^.]{0,40}?)?\b[^.]{0,60}\b(?:in|for) (?:weapons?|military|defense|defence|arms) (?:systems?|applications?|products?|industry|purposes?)\b[^.]{0,50}\b(?:prohibit\w*|forbid\w*|not permitted|not allowed|banned)\b/i,
      /\b(?:weapons?|military|defense|defence) (?:systems?|industry) use(?: of [^.]{0,40}?)? (?:is|are) (?:strictly )?(?:prohibit\w*|forbid\w*|not permitted|not allowed|banned)\b/i,
      frame(
        String.raw`\b${SHARED_BAN}\b[^.]{0,90}\b(?:weapons?|military|defense|defence|arms) (?:systems?|applications?|industry)\b`,
      ),
      // Internal-only / external-use frame (round 10): the
      // internal-only grant written with the adverb or the
      // external/outside object, next to "internal use only"
      // and "only within your organization" above, in every
      // word order. This is field-of-use, the same verdict as
      // the internal-use-only shapes. Permission and docs
      // wording ("you may use this software internally and
      // externally", "internal and external use is permitted",
      // "use outside your company is permitted / not
      // prohibited", "designed for internal and external use")
      // has no only/ban frame or is stripped and stays CLEAR.
      // "You may only use this software internally." /
      // "Use this software only internally." / "internal use
      // only" (above) / "External use is prohibited." /
      // "This software may not be used outside your
      // organization." / "Use outside your company is
      // prohibited." / "You may not use this software outside
      // your company."
      /\b(?:may|can|shall|will) only (?:use|access|run|operate|deploy|host)\b[^.]{0,80}\binternally\b/i,
      /\bonly (?:use|access|run|operate|deploy|host)\b[^.]{0,80}\binternally\b/i,
      /\b(?:use|access|run|operate|deploy|host)\b[^.]{0,80}\bonly internally\b/i,
      /\b(?:use|access)\b[^.]{0,80}\binternally only\b/i,
      /\bonly be (?:used|accessed|run|operated|deployed|hosted) internally\b/i,
      /\bbe (?:used|accessed|run|operated|deployed|hosted) only internally\b/i,
      /\b(?:used|accessed|run|operated|deployed|hosted) only internally\b/i,
      /\bexternal (?:use|deployment|access|hosting|operation)(?: of [^.]{0,40}?)? (?:is|are) (?:strictly )?(?:prohibit\w*|forbid\w*|not permitted|not allowed|not authori[sz]ed|banned)\b/i,
      /\b(?:may|shall|must|will) not (?:use|access|run|operate|deploy|host)\b[^.]{0,80}\bexternally\b/i,
      /\b(?:using|deploying|hosting|operating|running)\b[^.]{0,80}\bexternally\b[^.]{0,50}\b(?:prohibit\w*|forbid\w*|not permitted|not allowed|banned)\b/i,
      /\b(?:prohibit\w*|forbid\w*|not permitted|not allowed)\b[^.]{0,80}\bexternal (?:use|deployment|access|hosting|operation)\b/i,
      frame(
        String.raw`\b${SHARED_BAN}\b[^.]{0,90}\bexternal (?:use|deployment|access|hosting|operation)\b`,
      ),
      /\b(?:may|shall|must|will|can) not be (?:used|accessed|run|operated|deployed|hosted)\b[^.]{0,70}\b(?:outside|beyond) (?:your|the|an?|our) (?:organization|organisation|company|enterprise|business|institution)\b/i,
      /\b(?:may|shall|must|will) not (?:use|access|run|operate|deploy|host)\b[^.]{0,90}\b(?:outside|beyond) (?:your|the|an?|our) (?:organization|organisation|company|enterprise|business|institution)\b/i,
      /\b(?:use|access|deployment|hosting|operation)(?: of [^.]{0,40}?)? (?:outside|beyond) (?:your|the|an?|our) (?:organization|organisation|company|enterprise|business|institution)\b[^.]{0,50}\b(?:prohibit\w*|forbid\w*|not permitted|not allowed|banned)\b/i,
      /\b(?:using|deploying|hosting|operating|running)\b[^.]{0,90}\b(?:outside|beyond) (?:your|the|an?|our) (?:organization|organisation|company|enterprise|business|institution)\b[^.]{0,50}\b(?:prohibit\w*|forbid\w*|not permitted|not allowed|banned)\b/i,
      /\bnot (?:licen[cs]ed|permitted|allowed|authori[sz]ed) for (?:use )?(?:outside|beyond) (?:your|the|an?|our) (?:organization|organisation|company|enterprise|business|institution)\b/i,
      frame(
        String.raw`\b${SHARED_BAN}\b[^.]{0,90}\b(?:outside|beyond) (?:your|the|an?|our) (?:organization|organisation|company|enterprise|business|institution)\b`,
      ),
      // Personal-purposes-only modal frame (round 10 MED):
      // the active modal twin of "for personal purposes
      // only" and "may only be used for personal purposes"
      // above. "You may only use this software for personal
      // purposes." Permission for personal and commercial
      // purposes has no only frame and stays CLEAR.
      /\b(?:may|can|shall|will) only (?:use|access|run|operate)\b[^.]{0,80}\bfor personal (?:purposes?|use)\b/i,
      /\bonly (?:use|access)\b[^.]{0,80}\bfor personal (?:purposes?|use)\b/i,
      /\b(?:use|access)\b[^.]{0,80}\bonly for personal (?:purposes?|use)\b/i,
      // Surveillance / gambling field frame (round 10 MED):
      // the named field is a purpose/application object, in
      // any word order, under a ban frame, next to the
      // military-purpose frame above. The sector list is
      // deliberately short and documented; permission
      // ("may be used for surveillance purposes") stays
      // CLEAR.
      /\b(?:may|shall|must|will) not use\b[^.]{0,80}\b(?:for (?:surveillance|gambling)(?: (?:purposes?|applications?|use))?|in (?:surveillance|gambling) (?:applications?|systems?|contexts?|settings?|operations?))\b/i,
      /\b(?:may|shall|must|will|can) not be (?:used|accessed|operated|run|deployed)\b[^.]{0,70}\b(?:for (?:surveillance|gambling)(?: (?:purposes?|applications?|use))?|in (?:surveillance|gambling) (?:applications?|systems?|contexts?|settings?|operations?))\b/i,
      /\buse\b[^.]{0,70}\b(?:for (?:surveillance|gambling)(?: (?:purposes?|applications?))?|in (?:surveillance|gambling) (?:applications?|contexts?|settings?|operations?))\b[^.]{0,50}\b(?:prohibit\w*|forbid\w*|not permitted|not allowed|not authori[sz]ed|banned)\b/i,
      /\b(?:surveillance|gambling) (?:use|purposes?|applications?|contexts?|operations?)(?: of [^.]{0,40}?)? (?:is|are) (?:strictly )?(?:prohibit\w*|forbid\w*|not permitted|not allowed|not licen[cs]ed|banned)\b/i,
      /\b(?:prohibit\w*|forbid\w*|not permitted|not allowed)\b[^.]{0,80}\b(?:surveillance|gambling) (?:use|purposes?|applications?)\b/i,
      frame(
        String.raw`\b${SHARED_BAN}\b[^.]{0,90}\b(?:for (?:surveillance|gambling)(?: (?:purposes?|applications?|use))?|in (?:surveillance|gambling) (?:applications?|contexts?|settings?|operations?)|(?:surveillance|gambling) (?:use|purposes?|applications?))\b`,
      ),
    ],
  },
  {
    id: "noncommercial",
    severity: "review",
    title: "Noncommercial restriction",
    why: "Commercial use is restricted or prohibited. A company shipping a product usually cannot rely on this grant.",
    fix: "Treat the dependency as unavailable for commercial use until you hold a commercial license.",
    patterns: [
      // Narrow shapes only: GPL-3 says "noncommercially" and GPL-2
      // allows an alternative "for noncommercial distribution";
      // neither is a noncommercial-use ban.
      /\bnon-?commercial (purposes?|use|only|license|licence)\b/i,
      /not for commercial/i,
      /commercial use (is )?(strictly )?(prohibited|not permitted|forbidden|not allowed)/i,
      // CC BY-NC frame: "You may not use the material for
      // commercial purposes." Prohibition verb + commercial
      // object; CC0's "for any purposes, including commercial
      // purposes" has no prohibition verb and stays CLEAR.
      /\b(may|shall|must|will) not use\b[^.]{0,60}\bfor commercial (purposes?|use|gain|advantage)\b/i,
      /\bnot (to be )?used for commercial (purposes?|use)\b/i,
      /\bcommercial (purposes?|use) (is|are) (strictly )?(prohibited|not permitted|forbidden|not allowed)\b/i,
      // User-class frame: "Non-commercial entities only may use
      // this software." GPL-2's "allowed only for noncommercial
      // distribution" is not an entities/use-only frame.
      /\bnon-?commercial (entities|organizations|organisations|companies|users|use|purposes?) only\b/i,
      /\bonly (for )?non-?commercial (use|purposes?|entities|organizations|organisations)\b/i,
      // "Use by for-profit companies is not permitted."
      /\buse by for-?profit\b[^.]{0,50}\b(not permitted|prohibited|forbidden|not allowed)\b/i,
      /\bfor-?profit (companies|entities|organizations|organisations) (are|is) not (eligible|licensed|permitted|allowed)\b/i,
      // Authorization-negation frame x commercial object (shared
      // with the AI and crawl rules).
      /\bnot authori[sz]ed to use\b[^.]{0,60}\b(commercially|for commercial (purposes?|use|gain))\b/i,
      /\bnot authori[sz]ed for commercial (use|purposes?)\b/i,
      /\bunauthori[sz]ed commercial (use|exploitation)\b/i,
      // Commercial-exploitation frame, both word orders.
      /\bcommercial exploitation\b[^.]{0,50}\b(not permitted|prohibited|forbidden|not allowed|not authori[sz]ed)\b/i,
      /\b(prohibit\w*|forbid\w*|not permitted|not allowed|may not|must not|shall not)\b[^.]{0,60}\bcommercial exploitation\b/i,
      // For-profit / revenue frame, both word orders.
      /\b(use|using|exploitation)\b[^.]{0,50}\bfor profit\b[^.]{0,50}\b(prohibited|not permitted|forbidden|not allowed)\b/i,
      /\bfor-?profit use\b[^.]{0,60}\b(prohibited|not permitted|forbidden|not allowed|requires)\b/i,
      /\b(prohibit\w*|forbid\w*|not permitted|not allowed|may not|must not|shall not)\b[^.]{0,70}\b(for profit|revenue[ -]?generating|monetary gain|financial gain)\b/i,
      /\brevenue[ -]?generating\b[^.]{0,50}\b(prohibited|not permitted|forbidden|not allowed)\b/i,
      /\b(for profit|monetary gain|commercial gain|financial gain)\b[^.]{0,50}\b(prohibited|not permitted|forbidden|not allowed)\b/i,
      // Paid-license-required frame, both word orders: the license
      // noun is the subject ("a commercial/paid license is
      // required for production/commercial use") or the use is
      // ("commercial use requires a separate license").
      /\b(commercial|paid|separate) (licen[cs]e|subscription|agreement) is required for (any )?(production|commercial|for-?profit)\b/i,
      /\b(commercial|for-?profit) use requires (a )?(commercial|paid|separate) (licen[cs]e|subscription|agreement)\b/i,
      // Shared covenant / negated-permit / refrain frame x
      // commercial object: "You agree not to use this software
      // commercially / for commercial purposes.", "This license
      // does not permit/allow/authorize commercial use.",
      // "Nothing herein permits commercial exploitation."
      frame(
        String.raw`\b${SHARED_BAN}\b[^.]{0,90}\b(?:commercial(?:ly| use| purposes?| exploitation| products?| settings?| contexts?| environments?| applications?| deployment)?|for profit|revenue[ -]?generating|monetary gain|financial gain|exploit\w* [^.]{0,40} commercially|commercially exploit\w*)\b`,
      ),
      // Commercial-object frame (round 4): the commercial noun
      // is a product/setting/context, not only "use/purposes".
      // "Use in a commercial product/setting/context is
      // prohibited/not permitted." Both word orders; a bare
      // mention of commercial products in a grant stays CLEAR.
      /\buse (?:in|within|as part of) (?:a |any |an )?commercial (?:products?|settings?|contexts?|environments?|applications?|services?|offerings?)\b[^.]{0,50}\b(?:prohibit\w*|forbid\w*|not permitted|not allowed|banned)\b/i,
      /\b(?:prohibit\w*|forbid\w*|not permitted|not allowed|may not|must not|shall not)\b[^.]{0,60}\buse (?:in|within|as part of) (?:a |any |an )?commercial\b/i,
      /\bcommercial (?:deployment|products?|settings?|contexts?|environments?|applications?|services?) (?:is|are) (?:strictly )?(?:prohibit\w*|forbid\w*|not permitted|not allowed|banned)\b/i,
      // Sell / charge frame: "You may not sell this software or
      // charge for its use." / "Selling this software is
      // prohibited." / "You may not charge a fee for this
      // software." The object must be the software or its use,
      // so Apache/GPL/MPL permission to charge a fee for
      // support, warranty, or transferring a copy stays CLEAR.
      /\b(?:may|shall|must|will) not (?:sell|resell)\b[^.]{0,40}\b(?:software|code|work|program|library|product|copies|it|this)\b/i,
      /\b(?:selling|reselling|sale) (?:of )?(?:this|the) (?:software|code|work|program|library|product)\b[^.]{0,40}\b(?:prohibit\w*|forbid\w*|not permitted|not allowed|banned)\b/i,
      frame(
        String.raw`\b${SHARED_BAN}\b[^.]{0,60}\b(?:sell|resell|selling|reselling)\b[^.]{0,40}\b(?:software|code|work|program|library|product|copies)\b`,
      ),
      /\b(?:may|shall|must|will) not charge\b[^.]{0,50}\bfor (?:its use|the use|use of|access(?: to)?|this|the software|the code|the work)\b/i,
      /\bcharging (?:a fee )?for (?:its use|the use|access to|this software|the software)\b[^.]{0,40}\b(?:prohibit\w*|forbid\w*|not permitted|not allowed)\b/i,
      // Bare subscription gate for commercial use (no paid/
      // commercial adjective needed): "A subscription is
      // required for commercial use." Production wording is in
      // the source-available rule.
      /\bsubscription is required for (?:any )?(?:commercial|for-?profit)\b/i,
      /\bcommercial use requires (?:an? )?(?:active |paid )?subscription\b/i,
      // Contact-to-purchase gate: "For commercial use, contact
      // us to purchase a commercial license." A contact line for
      // support or warranty (no license object) stays CLEAR.
      /\bcontact\b[^.]{0,70}\b(?:purchase|obtain|buy|acquire)\b[^.]{0,40}\b(?:commercial|paid|separate) licen[cs]e\b/i,
      /\bfor commercial (?:use|purposes?)\b[^.]{0,60}\bcontact\b[^.]{0,60}\blicen[cs]e\b/i,
      // Business object frame (round 5): "Business use of this
      // software is prohibited." / "Use for business purposes
      // is prohibited/not permitted." Both word orders, plus
      // the shared covenant/negated-permit frame. A permission
      // ("business use is permitted", "no restriction on
      // business use") has no prohibition verb or is stripped.
      /\bbusiness (?:use|purposes?)(?: of [^.]{0,40}?)? (?:is|are) (?:strictly )?(?:prohibit\w*|forbid\w*|not permitted|not allowed|not authori[sz]ed|banned)\b/i,
      /\buse for business (?:purposes?|use)\b[^.]{0,50}\b(?:prohibit\w*|forbid\w*|not permitted|not allowed|banned)\b/i,
      /\b(?:prohibit\w*|forbid\w*|not permitted|not allowed|may not|must not|shall not)\b[^.]{0,60}\bbusiness (?:use|purposes?)\b/i,
      frame(
        String.raw`\b${SHARED_BAN}\b[^.]{0,90}\b(?:business (?:use|purposes?)|commercial (?:entities|users|organizations|organisations|companies)|moneti[sz]\w*|(?:earn|generate|derive) (?:revenue|profit|income))\b`,
      ),
      // Commercial-subject frame (round 5): the banned class is
      // the sentence subject. "Commercial entities may not use
      // this software." / "Commercial users/organizations are
      // not permitted/licensed to use ..." / "Use by commercial
      // entities is prohibited."
      /\bcommercial (?:entities|users|organizations|organisations|companies|customers) (?:may|shall|must|will) not (?:use|access|copy|distribute|download|install|run)\b/i,
      /\bcommercial (?:entities|users|organizations|organisations|companies|customers) (?:are|is) (?:not permitted|not allowed|not licen[cs]ed|not authori[sz]ed|not eligible|prohibited|forbidden|barred|banned|ineligible|denied)\b/i,
      /\buse by commercial (?:entities|users|organizations|organisations|companies)\b[^.]{0,50}\b(?:prohibit\w*|forbid\w*|not permitted|not allowed|banned)\b/i,
      // Monetization / earn frame (round 5): "Monetization of
      // this software in any form is prohibited." / "You may
      // not monetize this software." / "You may not earn/
      // generate revenue/profit/income from this software." /
      // "You may not profit from this software." Permission to
      // charge for support/warranty has no may-not earn frame
      // and stays CLEAR.
      /\bmoneti[sz]ation\b[^.]{0,60}\b(?:prohibit\w*|forbid\w*|not permitted|not allowed|banned)\b/i,
      /\b(?:prohibit\w*|forbid\w*|not permitted|not allowed|may not|must not|shall not)\b[^.]{0,60}\bmoneti[sz]\w*\b/i,
      /\b(?:may|shall|must|will) not (?:earn|generate|derive|make) (?:any )?(?:revenue|profit|income|money) from\b/i,
      /\b(?:may|shall|must|will) not profit from\b/i,
      /\b(?:earning|generating) (?:revenue|profit|income) from\b[^.]{0,50}\b(?:prohibit\w*|forbid\w*|not permitted|not allowed|banned)\b/i,
      // Companies-must-pay gate (round 5 MED): "Companies must
      // pay a fee / for a license / to use this software." The
      // payment object is required, so tax or invoice language
      // ("companies must pay taxes") stays CLEAR.
      /\b(?:companies|businesses|commercial (?:users|entities|organizations|organisations)) (?:must|shall|will) (?:pay|purchase|obtain|buy)\b[^.]{0,50}\b(?:fee|licen[cs]e|subscription|paid plan|for (?:use|access|this|the)|to (?:use|access))\b/i,
      /\b(?:companies|businesses) must pay for (?:use|access)\b/i,
      // At-work frame (round 5 MED): "You may not use this
      // software at work." / "Use at work is prohibited."
      /\b(?:may|shall|must|will) not use\b[^.]{0,50}\bat work\b/i,
      /\buse (?:of [^.]{0,40}? )?at work (?:is )?(?:strictly )?(?:prohibit\w*|forbid\w*|not permitted|not allowed|banned)\b/i,
      // Financial-gain object (round 6 MED): the same gain frame
      // as monetary/commercial gain, written with "financial".
      // "You may not use this software for financial gain." /
      // "Use for financial gain is prohibited."
      /\b(?:may|shall|must|will) not use\b[^.]{0,60}\bfor (?:financial|monetary|commercial) gain\b/i,
      /\buse for (?:financial|monetary|commercial) gain\b[^.]{0,50}\b(?:prohibit\w*|forbid\w*|not permitted|not allowed|banned)\b/i,
      // Exploit-commercially frame (round 6 MED): the verb form
      // of the commercial-exploitation noun frame, both orders.
      // "You may not exploit this software commercially." /
      // "Commercially exploiting this software is prohibited." /
      // "Exploiting the code commercially is forbidden."
      /\b(?:may|shall|must|will) not exploit\b[^.]{0,60}\bcommercially\b/i,
      /\bcommercially exploiting\b[^.]{0,70}\b(?:prohibit\w*|forbid\w*|not permitted|not allowed|banned)\b/i,
      /\bexploiting\b[^.]{0,60}\bcommercially\b[^.]{0,50}\b(?:prohibit\w*|forbid\w*|not permitted|not allowed|banned)\b/i,
      /\b(?:prohibit\w*|forbid\w*|not permitted|not allowed)\b[^.]{0,60}\b(?:exploit\w* [^.]{0,40} commercially|commercially exploit\w*)\b/i,
      // Passive class frame (round 7): the banned commercial
      // class follows the passive verb instead of leading the
      // sentence. A permission ("may be used by for-profit
      // entities", "use by commercial entities is permitted")
      // has no modal-not / prohibition predicate and stays
      // CLEAR.
      // "This software may not be used by for-profit
      // entities/organizations." / "may not be used by
      // commercial entities." / "Use by for-profit
      // organizations is prohibited."
      /\b(?:may|shall|must|will|can) not be (?:used|accessed|operated|run|deployed|downloaded|installed) by (?:for-?profit|commercial) (?:entities|organizations|organisations|companies|users|customers|businesses|enterprises)\b/i,
      /\bnot be (?:used|accessed|operated|run|deployed) by (?:for-?profit|commercial) (?:entities|organizations|organisations|companies|users|customers|businesses|enterprises)\b/i,
      /\buse by (?:for-?profit|commercial) (?:entities|organizations|organisations|companies|users|customers|businesses|enterprises)\b[^.]{0,50}\b(?:prohibit\w*|forbid\w*|not permitted|not allowed|not licen[cs]ed|banned)\b/i,
      /\b(?:for-?profit|commercial) (?:entities|organizations|organisations|companies|users|customers|businesses) (?:may|shall|must|will) not (?:use|access|copy|distribute|download|install|run)\b/i,
      /\b(?:for-?profit|commercial) (?:entities|organizations|organisations|companies|users|customers|businesses) (?:are|is) (?:not permitted|not allowed|not licen[cs]ed|not authori[sz]ed|not eligible|prohibited|forbidden|barred|banned|ineligible|denied)\b/i,
      /\bnot (?:licen[cs]ed|permitted|allowed|authori[sz]ed) for use by (?:for-?profit|commercial) (?:entities|organizations|organisations|companies|users|businesses)\b/i,
      /\b(?:may|shall|must|will) not (?:allow|permit) (?:for-?profit|commercial) (?:entities|organizations|organisations|companies|users|businesses) to (?:use|access)\b/i,
      frame(
        String.raw`\b${SHARED_BAN}\b[^.]{0,90}\b(?:be used by|use by|used by) (?:for-?profit|commercial) (?:entities|organizations|organisations|companies|users|businesses)\b`,
      ),
      // Embed/include frame (round 7 MED): the commercial
      // object is the product the software is folded into.
      // GPL's "does not permit incorporating your program into
      // proprietary programs" has no commercial-product object
      // and stays CLEAR.
      // "You may not embed/include this software in a
      // commercial product / a product you sell."
      /\b(?:may|shall|must|will) not (?:embed|include|incorporate|bundle|integrate)\b[^.]{0,80}\b(?:in|into|as part of) (?:a |an |any )?(?:commercial (?:products?|offerings?|services?|applications?)|products? (?:you|that you) sell|products? for sale|paid products?)\b/i,
      /\b(?:embedding|including|incorporating|bundling|integrating)\b[^.]{0,80}\b(?:in|into|as part of) (?:a |an |any )?(?:commercial (?:products?|offerings?|services?|applications?)|products? (?:you|that you) sell|paid products?)\b[^.]{0,50}\b(?:prohibit\w*|forbid\w*|not permitted|not allowed|banned)\b/i,
      frame(
        String.raw`\b${SHARED_BAN}\b[^.]{0,90}\b(?:embed|include|incorporate|bundle|integrate)\b[^.]{0,70}\bcommercial (?:products?|offerings?|services?|applications?)\b`,
      ),
      // Charging-for-services frame (round 7 MED): the fee is
      // for services built on the software, not for support or
      // warranty (Apache/GPL/MPL permission to charge for
      // support stays CLEAR: no based-on/using object).
      // "Charging fees for services based on this software is
      // prohibited." / "You may not charge for services using
      // this software."
      /\bcharging (?:fees? )?(?:for )?(?:services?|a service)\b[^.]{0,60}\b(?:based on|using|built on|derived from|powered by) (?:this|the) (?:software|code|work|program|library)\b[^.]{0,50}\b(?:prohibit\w*|forbid\w*|not permitted|not allowed|banned)\b/i,
      /\b(?:may|shall|must|will) not charge\b[^.]{0,70}\bfor (?:services?|a service)\b[^.]{0,60}\b(?:based on|using|built on|derived from|powered by) (?:this|the) (?:software|code|work|program|library)\b/i,
      /\bcharge (?:fees? )?for (?:services?|a service)\b[^.]{0,60}\b(?:based on|using) (?:this|the) (?:software|code|work|program)\b[^.]{0,50}\b(?:prohibit\w*|forbid\w*|not permitted|not allowed)\b/i,
      frame(
        String.raw`\b${SHARED_BAN}\b[^.]{0,80}\bcharg\w*\b[^.]{0,70}\bfor (?:services?|a service)\b[^.]{0,60}\b(?:based on|using|built on|derived from) (?:this|the) (?:software|code|work|program|library)\b`,
      ),
      // Class-noun frame (round 8): the banned class is a bare
      // class noun (companies/businesses/enterprises/
      // corporations) or an enterprise/corporate/business use
      // noun, in any word order, under a ban frame. Benign
      // business description and permission ("companies may
      // use this software", "designed for enterprise use",
      // "enterprise use is permitted / not prohibited") has no
      // ban frame or is stripped and stays CLEAR.
      // "Use by companies/businesses/enterprises is
      // prohibited." / "This software may not be used by
      // corporations." / "Enterprise/corporate use of this
      // software is prohibited." / "Use of this software in a
      // business is prohibited." / "Commercial deployment of
      // this software is prohibited."
      frame(
        String.raw`\b(?:use|access)(?: of [^.]{0,40}?)? by ${CLASS}\b[^.]{0,50}\b(?:prohibit\w*|forbid\w*|not permitted|not allowed|not licen[cs]ed|not authori[sz]ed|banned)\b`,
      ),
      frame(
        String.raw`\b(?:may|shall|must|will|can) not be (?:used|accessed|operated|run|deployed|downloaded|installed) by ${CLASS}\b`,
      ),
      frame(
        String.raw`\bnot be (?:used|accessed|operated|run|deployed) by ${CLASS}\b`,
      ),
      frame(
        String.raw`\b${CLASS} (?:may|shall|must|will) not (?:use|access|copy|distribute|download|install|run)\b`,
      ),
      frame(
        String.raw`\b${CLASS} (?:are|is) (?:not permitted|not allowed|not licen[cs]ed|not authori[sz]ed|not eligible|prohibited|forbidden|barred|banned|ineligible|denied)\b`,
      ),
      frame(
        String.raw`\bnot (?:licen[cs]ed|permitted|allowed|authori[sz]ed) for use by ${CLASS}\b`,
      ),
      frame(
        String.raw`\b(?:may|shall|must|will) not (?:allow|permit) ${CLASS} to (?:use|access)\b`,
      ),
      frame(
        String.raw`\b${SHARED_BAN}\b[^.]{0,90}\b(?:be used by|use by|used by) ${CLASS}\b`,
      ),
      /\b(?:enterprise|corporate|business) (?:use|purposes?)(?: of [^.]{0,40}?)? (?:is|are) (?:strictly )?(?:prohibit\w*|forbid\w*|not permitted|not allowed|not authori[sz]ed|not licen[cs]ed|banned)\b/i,
      /\b(?:prohibit\w*|forbid\w*|not permitted|not allowed|may not|must not|shall not)\b[^.]{0,60}\b(?:enterprise|corporate) (?:use|purposes?)\b/i,
      /\bnot (?:licen[cs]ed|permitted|allowed|authori[sz]ed) for (?:enterprise|corporate|business) use\b/i,
      frame(
        String.raw`\b${SHARED_BAN}\b[^.]{0,90}\b(?:enterprise|corporate) (?:use|purposes?)\b`,
      ),
      // Use in a business / business setting: the setting noun
      // is the object, under a ban frame only.
      /\buse(?: of [^.]{0,40}?)? in (?:a |an |any )?(?:business|enterprise|corporation|company)(?: (?:setting|context|environment))?\b[^.]{0,50}\b(?:prohibit\w*|forbid\w*|not permitted|not allowed|banned)\b/i,
      /\b(?:may|shall|must|will) not use\b[^.]{0,70}\bin (?:a |an |any )?(?:business|enterprise|corporation|company)(?: (?:setting|context|environment))?\b/i,
      /\buse(?: of [^.]{0,40}?)? in (?:a |an |any )?(?:business|commercial) (?:setting|context|environment)\b[^.]{0,50}\b(?:prohibit\w*|forbid\w*|not permitted|not allowed|banned)\b/i,
      frame(
        String.raw`\b${SHARED_BAN}\b[^.]{0,90}\buse\b[^.]{0,60}\bin (?:a |an |any )?(?:business|enterprise|corporation|company)\b`,
      ),
      // Commercial/enterprise deployment noun subject, with or
      // without the of-phrase ("commercial deployment of this
      // software is prohibited").
      /\b(?:commercial|enterprise|corporate|business) deployment(?: of [^.]{0,40}?)? (?:is|are) (?:strictly )?(?:prohibit\w*|forbid\w*|not permitted|not allowed|banned)\b/i,
      /\b(?:prohibit\w*|forbid\w*|not permitted|not allowed)\b[^.]{0,60}\b(?:commercial|enterprise|corporate) deployment\b/i,
      frame(
        String.raw`\b${SHARED_BAN}\b[^.]{0,80}\b(?:commercial|enterprise|corporate) deployment\b`,
      ),
      // Selling-access frame (round 8 MED): the thing sold is
      // access, next to the sell-the-software frame above.
      // "Selling access to this software is prohibited." /
      // "You may not sell access to this software."
      /\b(?:selling|reselling|sale of) access\b[^.]{0,60}\b(?:prohibit\w*|forbid\w*|not permitted|not allowed|banned)\b/i,
      /\b(?:may|shall|must|will) not (?:sell|resell) access\b/i,
      frame(
        String.raw`\b${SHARED_BAN}\b[^.]{0,70}\b(?:sell|resell|selling|reselling) access\b`,
      ),
      // Commercial-activity / profit-making object (round 9):
      // the commercial noun is an activity, not only use or
      // purposes. "Use in connection with any commercial
      // activity is prohibited." / "You may not use this
      // software for any commercial activity." /
      // "Profit-making use of this software is prohibited."
      // Permission ("may be used in connection with commercial
      // activity", "profit-making use is permitted") stays
      // CLEAR.
      /\buse(?: of [^.]{0,40}?)? in connection with (?:any )?(?:commercial|business) (?:activity|activities|operations?|business|enterprise)\b[^.]{0,50}\b(?:prohibit\w*|forbid\w*|not permitted|not allowed|banned)\b/i,
      /\b(?:may|shall|must|will) not use\b[^.]{0,80}\bin connection with (?:any )?(?:commercial|business) (?:activity|activities|operations?|business|enterprise)\b/i,
      /\busing\b[^.]{0,80}\bin connection with (?:any )?(?:commercial|business) (?:activity|activities|operations?)\b[^.]{0,50}\b(?:prohibit\w*|forbid\w*|not permitted|not allowed|banned)\b/i,
      /\buse(?: of [^.]{0,40}?)? for (?:any )?(?:commercial|business) (?:activity|activities)\b[^.]{0,50}\b(?:prohibit\w*|forbid\w*|not permitted|not allowed|banned)\b/i,
      /\b(?:may|shall|must|will) not use\b[^.]{0,70}\bfor (?:any )?(?:commercial|business) (?:activity|activities)\b/i,
      /\bprofit[ -]making (?:use|purposes?|activity|activities)(?: of [^.]{0,40}?)? (?:is|are) (?:strictly )?(?:prohibit\w*|forbid\w*|not permitted|not allowed|banned)\b/i,
      /\buse for profit[ -]making (?:purposes?|activity|activities)\b[^.]{0,50}\b(?:prohibit\w*|forbid\w*|not permitted|not allowed|banned)\b/i,
      /\b(?:may|shall|must|will) not use\b[^.]{0,70}\bfor profit[ -]making\b/i,
      /\b(?:prohibit\w*|forbid\w*|not permitted|not allowed)\b[^.]{0,70}\b(?:in connection with (?:any )?(?:commercial|business) (?:activity|activities)|profit[ -]making (?:use|purposes?|activity|activities))\b/i,
      frame(
        String.raw`\b${SHARED_BAN}\b[^.]{0,90}\b(?:in connection with (?:any )?(?:commercial|business) (?:activity|activities|operations?)|for (?:any )?(?:commercial|business) (?:activity|activities)|profit[ -]making (?:use|purposes?|activity|activities))\b`,
      ),
      // Compound class frame (round 9): the banned class is a
      // compound noun (corporate/enterprise/commercial/
      // business customers or clients), next to the bare
      // class-noun frame above, in any word order. A class
      // subject is REVIEW here, never an excluded named
      // party. Permission ("corporate customers may use this
      // software") stays CLEAR.
      frame(
        String.raw`\b(?:corporate|enterprise|commercial|business) (?:customers|clients|users|entities|organizations|organisations|companies) (?:may|shall|must|will) not (?:use|access|copy|distribute|download|install|run)\b`,
      ),
      frame(
        String.raw`\b(?:corporate|enterprise|commercial|business) (?:customers|clients|users|entities|organizations|organisations|companies) (?:are|is) (?:not permitted|not allowed|not licen[cs]ed|not authori[sz]ed|not eligible|prohibited|forbidden|barred|banned|ineligible|denied)\b`,
      ),
      frame(
        String.raw`\b(?:use|access)(?: of [^.]{0,40}?)? by (?:corporate|enterprise|commercial|business) (?:customers|clients|users|entities|organizations|organisations|companies)\b[^.]{0,50}\b(?:prohibit\w*|forbid\w*|not permitted|not allowed|not licen[cs]ed|banned)\b`,
      ),
      frame(
        String.raw`\b(?:may|shall|must|will|can) not be (?:used|accessed|operated|run|deployed|downloaded|installed) by (?:corporate|enterprise|commercial|business) (?:customers|clients|users|entities|organizations|organisations|companies)\b`,
      ),
      frame(
        String.raw`\bnot (?:licen[cs]ed|permitted|allowed|authori[sz]ed) for use by (?:corporate|enterprise|commercial|business) (?:customers|clients|users|entities|organizations|organisations|companies)\b`,
      ),
      frame(
        String.raw`\b(?:may|shall|must|will) not (?:allow|permit) (?:corporate|enterprise|commercial|business) (?:customers|clients|users|entities|organizations|organisations|companies) to (?:use|access)\b`,
      ),
      frame(
        String.raw`\b${SHARED_BAN}\b[^.]{0,90}\b(?:be used by|use by|used by) (?:corporate|enterprise|commercial|business) (?:customers|clients|users|entities|organizations|organisations|companies)\b`,
      ),
      // Within/inside-organization frame (round 9): the
      // setting preposition is within/inside, next to the
      // use-in-a-business frame above. "Use within a company
      // / an enterprise is prohibited." / "You may not use
      // this software inside a business." Permission ("use
      // within a company is permitted") stays CLEAR.
      /\buse(?: of [^.]{0,40}?)? (?:within|inside) (?:a |an |any |the )?(?:company|enterprise|business|corporation|organization|organisation)(?: (?:setting|context|environment))?\b[^.]{0,50}\b(?:prohibit\w*|forbid\w*|not permitted|not allowed|banned)\b/i,
      /\b(?:may|shall|must|will) not use\b[^.]{0,80}\b(?:within|inside) (?:a |an |any |the )?(?:company|enterprise|business|corporation|organization|organisation)\b/i,
      /\busing\b[^.]{0,80}\b(?:within|inside) (?:a |an |any |the )?(?:company|enterprise|business|corporation|organization|organisation)\b[^.]{0,50}\b(?:prohibit\w*|forbid\w*|not permitted|not allowed|banned)\b/i,
      frame(
        String.raw`\b${SHARED_BAN}\b[^.]{0,90}\buse\b[^.]{0,70}\b(?:within|inside) (?:a |an |any |the )?(?:company|enterprise|business|corporation|organization|organisation)\b`,
      ),
      // Modal-frame twins (round 10 MED): the modal form of
      // the noun frames above, so the verdict does not flip
      // with word order. "You may not use this software in a
      // commercial setting." (noun: use in a commercial
      // setting is prohibited) / "You may not commercially
      // exploit this software." (noun: commercially
      // exploiting ... is prohibited) / "You may not exploit
      // this software for commercial gain." Permission
      // ("suitable for commercial environments", "you may
      // commercially exploit this software") stays CLEAR.
      /\b(?:may|shall|must|will) not (?:use|run|operate|deploy|host)\b[^.]{0,90}\bin (?:a |an |any )?commercial (?:setting|context|environment|application)s?\b/i,
      /\b(?:may|shall|must|will|can) not be (?:used|run|operated|deployed|hosted)\b[^.]{0,80}\bin (?:a |an |any )?commercial (?:setting|context|environment|application)s?\b/i,
      /\b(?:using|running|operating|deploying|hosting)\b[^.]{0,90}\bin (?:a |an |any )?commercial (?:setting|context|environment|application)s?\b[^.]{0,50}\b(?:prohibit\w*|forbid\w*|not permitted|not allowed|banned)\b/i,
      /\b(?:may|shall|must|will) not commercially exploit\b/i,
      /\bcommercially exploit\w*\b[^.]{0,80}\b(?:prohibit\w*|forbid\w*|not permitted|not allowed|banned)\b/i,
      /\b(?:may|shall|must|will) not exploit\b[^.]{0,80}\bfor (?:commercial|monetary|financial) gain\b/i,
      /\b(?:may|shall|must|will) not exploit\b[^.]{0,80}\bfor profit\b/i,
      /\bexploit\w*\b[^.]{0,80}\bfor (?:commercial|monetary|financial) gain\b[^.]{0,50}\b(?:prohibit\w*|forbid\w*|not permitted|not allowed|banned)\b/i,
      /\bexploitation\b[^.]{0,70}\bfor (?:commercial|monetary|financial) gain\b[^.]{0,50}\b(?:prohibit\w*|forbid\w*|not permitted|not allowed|banned)\b/i,
      /\b(?:prohibit\w*|forbid\w*|not permitted|not allowed)\b[^.]{0,80}\b(?:commercially exploit\w*|exploit\w* [^.]{0,60} for (?:commercial|monetary|financial) gain)\b/i,
      frame(
        String.raw`\b${SHARED_BAN}\b[^.]{0,90}\b(?:commercially exploit\w*|exploit\w* [^.]{0,60} for (?:commercial|monetary|financial) gain|use\b[^.]{0,70}\bin (?:a |an |any )?commercial (?:setting|context|environment|application)s?)\b`,
      ),
    ],
  },
  {
    id: "no-competing-use",
    severity: "review",
    title: "No-competing-use restriction",
    why: "The text bars competing products or services. Adopting it can limit what your own product may become.",
    fix: "Compare the clause against your product roadmap with counsel before adopting.",
    patterns: [
      /no-?competing/i,
      /may not (compete|offer a competing)/i,
      /competing (product|service|offering)/i,
      /must not compete/i,
      // "build a product that competes with the Licensor"
      /\bcompetes? with\b/i,
      /\bcompeting with\b/i,
      /(may not|must not|shall not)[^.]{0,70}\bcompet\w*/i,
      // Rival frame: the same ban written with "rivals" instead of
      // "competes with". A prohibition or a product/service object
      // is required; permission clauses ("you may build products
      // that compete with us") are stripped in scan.ts.
      /\b(may not|must not|shall not|not permitted|not allowed|prohibit\w*|forbid\w*)\b[^.]{0,80}\brival\w*\b/i,
      /\b(product|service|offering)\b[^.]{0,50}\b(rivals?|competes? with|competing with)\b/i,
      /\brivals? (the )?(licensor|author|company)('s)? (offering|product|service)\b/i,
      // Shared covenant / negated-permit / refrain frame x
      // competing object: "You agree/covenant not to offer a
      // competing service / not to compete with the Licensor.",
      // "This license does not permit competing with us.",
      // "Nothing herein allows a rival product."
      frame(String.raw`\b${SHARED_BAN}\b[^.]{0,90}\b(?:compet\w*|rival\w*)\b`),
      // Rival object first, prohibition after (round 5): "Use
      // of this software to develop a rival offering is
      // prohibited." / "Developing a rival/competing product
      // with this software is prohibited." The prohibition
      // predicate is required, so a description of a rival
      // product in a grant stays CLEAR.
      /\b(?:rival|competing) (?:offering|product|service|solution|platform)\b[^.]{0,70}\b(?:prohibit\w*|forbid\w*|not permitted|not allowed|banned)\b/i,
      /\b(?:developing|building|creating|offering|providing|launching)\b[^.]{0,60}\b(?:rival|competing|substitute)\b[^.]{0,70}\b(?:prohibit\w*|forbid\w*|not permitted|not allowed|banned)\b/i,
      // Competitor-subject frame (round 5): "Direct competitors
      // of the licensor may not use this software." / "Competitors
      // are not permitted/licensed to use ..." A competitor class
      // is not a named party, so this flags no-competing-use
      // REVIEW, not excluded-party (documented in docs/rules.md).
      /\b(?:direct )?competitors\b[^.]{0,60}\b(?:may|shall|must|will) not (?:use|access|copy|distribute|download|install|run)\b/i,
      /\b(?:direct )?competitors\b[^.]{0,60}\b(?:are|is) (?:not permitted|not allowed|not licen[cs]ed|not authori[sz]ed|not eligible|prohibited|forbidden|barred|banned|ineligible|denied)\b/i,
      /\buse by (?:direct )?competitors\b[^.]{0,50}\b(?:prohibit\w*|forbid\w*|not permitted|not allowed|banned)\b/i,
      // Substitute frame (round 5 MED): "You may not build a
      // substitute for this software." / "Building a substitute
      // product is prohibited." (gerund form above).
      /\b(?:may|shall|must|will) not (?:build|develop|create|offer|provide|launch)\b[^.]{0,60}\bsubstitute\b/i,
      frame(
        String.raw`\b${SHARED_BAN}\b[^.]{0,80}\bsubstitute (?:product|service|offering|for)\b`,
      ),
      // Substitute / competitive object (round 9 MED): the
      // competing thing is a substitute or directly
      // competitive product or service, in use-to, gerund,
      // noun-subject, modal, or shared-covenant order.
      // Permission ("you may build a substitute product",
      // "a competitive offering is permitted") stays CLEAR.
      /\buse\b[^.]{0,70}\bto (?:build|develop|create|offer|provide|launch)\b[^.]{0,60}\b(?:substitute|competing|competitive|rival)\b[^.]{0,60}\b(?:prohibit\w*|forbid\w*|not permitted|not allowed|banned)\b/i,
      /\b(?:substitute|competitive) (?:product|service|offering|solution|platform)\b[^.]{0,70}\b(?:prohibit\w*|forbid\w*|not permitted|not allowed|banned)\b/i,
      /\b(?:may|shall|must|will) not (?:build|develop|create|offer|provide|launch|sell)\b[^.]{0,70}\b(?:directly )?(?:competitive|substitute) (?:product|service|offering|solution|platform)\b/i,
      /\b(?:building|developing|creating|offering|providing|launching)\b[^.]{0,60}\b(?:directly )?(?:competitive|substitute) (?:product|service|offering|solution|platform)\b[^.]{0,60}\b(?:prohibit\w*|forbid\w*|not permitted|not allowed|banned)\b/i,
      frame(
        String.raw`\b${SHARED_BAN}\b[^.]{0,90}\b(?:directly )?(?:competitive|substitute) (?:product|service|offering|solution|platform)\b`,
      ),
    ],
  },
  {
    id: "source-available",
    severity: "review",
    title:
      "Source-available license family (BUSL, Elastic, Commons Clause, SSPL)",
    why: "Source-available terms look open but restrict production or competing use, sometimes until a change date. They are not OSI open source.",
    fix: "Read the production-use and change-date terms. Plan around the restriction or choose a standard license alternative.",
    patterns: [
      /business source license/i,
      /\bBUSL(-[0-9.]+)?\b/,
      /elastic license/i,
      /commons clause/i,
      /source-?available/i,
      /server side public license/i,
      /\bSSPL\b/,
      // Production/hosted-service gates that travel with
      // source-available terms, whatever the family name is.
      /\b(may|shall|must) not (offer|provide|make available)\b[^.]{0,60}\b(hosted|managed|cloud) service\b/i,
      /\bproduction use requires (a )?(commercial|paid|separate) (license|licence|subscription|agreement)\b/i,
      // The same gate with the license noun as subject (reversed
      // word order): "a commercial/paid license is required for
      // any production deployment/use".
      /\b(commercial|paid|separate) (licen[cs]e|subscription|agreement) is required for (any )?production\b/i,
      /\b(may|shall|must) not use\b[^.]{0,50}\bin production\b/i,
      /\bproduction use (is )?(strictly )?(prohibited|not permitted|forbidden|not allowed)\b/i,
      // BUSL structural markers, so an excerpt without the family
      // name still flags: the Additional Use Grant and Change
      // Date/License headings are BUSL-specific.
      /additional use grant/i,
      /\bchange (date|licen[cs]e)\s*:/i,
      // Bare subscription gate (round 4): no paid/commercial
      // adjective is required when the gated use is production
      // or commercial. "A subscription is required for
      // production/commercial use." / "Production use requires
      // a subscription." / "Production deployment requires a
      // paid subscription." A subscription for support alone
      // is not this frame.
      /\bsubscription is required for (?:any )?(?:production|commercial|for-?profit|hosted|deployment)\b/i,
      /\b(?:production|commercial|for-?profit) (?:use|deployment) requires (?:an? )?(?:active |paid |commercial |separate )?(?:subscription|licen[cs]e|agreement)\b/i,
      /\bsubscription is required to (?:use|deploy|run) (?:this|the) (?:software|code|work|program|library)\b/i,
      // Deploy-to-production gate, both word orders: "You may
      // view the source code but may not deploy it in
      // production." / "may not deploy this software to
      // production" / "Deployment to production is prohibited
      // without a commercial license." / "may not be deployed
      // in production" / "not for production deployment".
      /\b(?:may|shall|must|will) not deploy\b[^.]{0,60}\bproduction\b/i,
      /\bnot be deployed (?:to|in|into) production\b/i,
      /\bdeploy\w*\b[^.]{0,50}\bproduction\b[^.]{0,50}\b(?:prohibit\w*|forbid\w*|not permitted|not allowed|banned|requires)\b/i,
      /\b(?:prohibit\w*|forbid\w*|not permitted|not allowed)\b[^.]{0,60}\bdeploy\w*\b[^.]{0,50}\bproduction\b/i,
      frame(
        String.raw`\b${SHARED_BAN}\b[^.]{0,70}\bdeploy\w*\b[^.]{0,50}\bproduction\b`,
      ),
      /\bnot for production (?:use|deployment)\b/i,
      /\bproduction deployment (?:is )?(?:strictly )?(?:prohibit\w*|forbid\w*|not permitted|not allowed|banned)\b/i,
      // Shared covenant / negated-permit frame x production or
      // hosted-service object: "You agree not to use this in
      // production / offer it as a hosted service.", "This
      // license does not permit production use."
      frame(
        String.raw`\b${SHARED_BAN}\b[^.]{0,80}\b(?:production (?:use|deployment|access)|(?:use|using|run|running|operate|operating|deploy\w*)\b[^.]{0,50}\bin production\b|(?:hosted|managed|cloud) service)\b`,
      ),
      /\b(?:may|shall|must) not (?:run|operate)\b[^.]{0,50}\bin production\b/i,
      /\bproduction access requires (?:an? )?(?:active |paid |commercial |separate )?(?:subscription|licen[cs]e|agreement)\b/i,
      // Payment-object gate (round 5): the gated use is the
      // subject and the payment noun is the object, in either
      // order. "Use in production requires payment." /
      // "Production use requires a fee." / "Hosted use requires
      // a paid plan / a paid subscription / a subscription." /
      // "Payment/a fee/a paid plan is required for production
      // or hosted use." A fee for support or warranty is not
      // this frame: the gated use must be production, hosted,
      // commercial, deployment, or use of the software itself.
      /\b(?:use in production|production use|hosted use|commercial use|production deployment|hosted deployment|deployment) requires (?:payment|an? (?:fee|paid plan|paid subscription|subscription|paid licen[cs]e|commercial licen[cs]e|separate licen[cs]e)|paid (?:plan|subscription|licen[cs]e))\b/i,
      /\buse (?:of (?:this|the) (?:software|code|work|program|library) )?(?:in production|as a hosted service)\b[^.]{0,40}\brequires (?:payment|an? (?:fee|paid plan|paid subscription|subscription))\b/i,
      /\b(?:payment|a fee|a paid plan|a paid subscription) is required for (?:any )?(?:production|hosted|commercial|deployment)\b/i,
      /\b(?:payment|a fee|a paid plan) is required to (?:use|deploy|run|host) (?:this|the) (?:software|code|work|program|library)\b/i,
      /\bhosted (?:use|deployment|access) requires (?:an? )?(?:active |paid |commercial |separate )?(?:subscription|licen[cs]e|agreement|plan)\b/i,
      /\bsubscription is required for (?:any )?hosted\b/i,
      // Third-party service frame (round 5): "You may not offer/
      // provide this software to third parties as a service /
      // as a hosted service." / "Hosting this software for
      // third parties is prohibited." / "You may not host this
      // software for third parties."
      /\b(?:may|shall|must|will) not (?:offer|provide|make available)\b[^.]{0,70}\bto third parties as an? (?:hosted |managed |cloud )?service\b/i,
      /\b(?:may|shall|must|will) not (?:offer|provide)\b[^.]{0,60}\bas an? (?:hosted |managed |cloud )?service\b/i,
      /\bhosting\b[^.]{0,60}\bfor third parties\b[^.]{0,50}\b(?:prohibit\w*|forbid\w*|not permitted|not allowed|banned)\b/i,
      /\b(?:may|shall|must|will) not host\b[^.]{0,60}\bfor third parties\b/i,
      frame(
        String.raw`\b${SHARED_BAN}\b[^.]{0,80}\b(?:offer|provide|host\w*)\b[^.]{0,60}\b(?:to third parties|for third parties|as an? (?:hosted |managed |cloud )?service)\b`,
      ),
      // Revenue-threshold / user-cap paid gate (round 5 MED):
      // "If your annual revenue exceeds $1M, you must obtain a
      // commercial license." / "Organizations with revenue over
      // $5M require a paid license." / "Use by more than 10
      // users requires payment." The threshold and the paid
      // consequence must share the sentence; a bare size mention
      // stays CLEAR.
      /\b(?:annual )?(?:revenue|turnover|funding)\b[^.]{0,80}\b(?:exceed\w*|over|above|greater than|more than)\b[^.]{0,100}\b(?:must|shall|requires?|obtain|purchase|buy|pay)\b[^.]{0,60}\b(?:licen[cs]e|subscription|payment|fee|paid plan)\b/i,
      /\b(?:more than|over|exceeding|above) [0-9][0-9,]* (?:users|seats|employees|developers)\b[^.]{0,80}\b(?:requires?|must|shall|payment|fee|paid|licen[cs]e|subscription)\b/i,
      /\b(?:users|seats) (?:cap|limit)\b[^.]{0,60}\b(?:requires?|payment|fee|paid|licen[cs]e|subscription)\b/i,
      // Read-not-run frame (round 5 MED): "You may read/view
      // the source code but may not run/execute it." Source
      // visibility without a run right is source-available.
      /\b(?:may|can) (?:read|view|inspect|study)\b[^.]{0,80}\bbut (?:may|shall|must|will) not (?:run|execute|deploy|use|operate)\b/i,
      /\bread[ -]?only access\b[^.]{0,60}\b(?:execution|running|deployment) (?:is )?(?:prohibit\w*|not permitted|not allowed|forbidden)\b/i,
      // SaaS object frame (round 6): the hosted-service ban
      // written with the SaaS noun instead of "hosted service".
      // A prohibition frame is required, so a benign SaaS
      // mention ("you may offer it as SaaS", deployment docs,
      // "designed for SaaS applications") stays CLEAR, and
      // "SaaS use is not prohibited" is stripped as a double
      // negation before patterns run.
      // "You may not offer/use this software as a SaaS
      // product/offering/service." / "Offering this software
      // as a SaaS product is prohibited." / "Use of this
      // software as part of a SaaS offering is prohibited." /
      // "Use of this software to provide a SaaS service is
      // prohibited." / "SaaS use is prohibited."
      /\b(?:may|shall|must|will) not (?:offer|provide|use|operate|run|host|deploy|make available|sell)\b[^.]{0,80}\bas (?:a |an |part of an? )?(?:SaaS|software[ -]as[ -]a[ -]service)\b/i,
      /\b(?:offering|providing|using|use|hosting|operating|operation|making available)\b[^.]{0,90}\b(?:SaaS|software[ -]as[ -]a[ -]service)\b[^.]{0,60}\b(?:prohibit\w*|forbid\w*|not permitted|not allowed|not authori[sz]ed|banned)\b/i,
      /\b(?:SaaS|software[ -]as[ -]a[ -]service) (?:use|offering|product|service|deployment|access)(?: of [^.]{0,40}?)? (?:is|are) (?:strictly )?(?:prohibit\w*|forbid\w*|not permitted|not allowed|banned)\b/i,
      /\b(?:prohibit\w*|forbid\w*|not permitted|not allowed)\b[^.]{0,80}\b(?:SaaS|software[ -]as[ -]a[ -]service)\b/i,
      frame(
        String.raw`\b${SHARED_BAN}\b[^.]{0,90}\b(?:SaaS|software[ -]as[ -]a[ -]service)\b`,
      ),
      // Network-availability frame (round 6, the SSPL shape):
      // "You may not make this software / the functionality of
      // this software available (to third parties) over a
      // network." / "Making this software available over a
      // network is prohibited." / "You may not provide access
      // to this software over the internet." / "Providing
      // this software as a service over a network is
      // prohibited." / "offer the functionality to third
      // parties" / "make available as a hosted/managed
      // service". A permission ("you may provide access over
      // the internet") has no ban frame and stays CLEAR.
      /\b(?:may|shall|must|will) not make\b[^.]{0,90}\bavailable\b[^.]{0,80}\b(?:over (?:a|the) (?:network|internet)|to third parties)\b/i,
      /\bnot be made available\b[^.]{0,60}\b(?:over (?:a|the) (?:network|internet)|to third parties|as an? (?:hosted|managed|cloud) service)\b/i,
      /\bmaking\b[^.]{0,90}\bavailable\b[^.]{0,80}\b(?:over (?:a|the) (?:network|internet)|to third parties|as an? (?:hosted|managed|cloud) service)\b[^.]{0,60}\b(?:prohibit\w*|forbid\w*|not permitted|not allowed|banned)\b/i,
      /\bavailable (?:to third parties )?over (?:a|the) (?:network|internet)\b[^.]{0,50}\b(?:prohibit\w*|forbid\w*|not permitted|not allowed|banned)\b/i,
      /\b(?:may|shall|must|will) not (?:provide|offer|grant|give) access\b[^.]{0,70}\b(?:over|via|through) (?:a|the) (?:network|internet|web)\b/i,
      /\b(?:providing|offering|granting) access\b[^.]{0,70}\b(?:over|via|through) (?:a|the) (?:network|internet|web)\b[^.]{0,50}\b(?:prohibit\w*|forbid\w*|not permitted|not allowed|banned)\b/i,
      /\b(?:offering|providing|hosting)\b[^.]{0,90}\bas an? (?:hosted |managed |cloud )?service\b[^.]{0,60}\b(?:prohibit\w*|forbid\w*|not permitted|not allowed|banned)\b/i,
      /\b(?:may|shall|must|will) not (?:offer|provide|make available)\b[^.]{0,80}\b(?:functionality|features?)\b[^.]{0,60}\bto third parties\b/i,
      /\b(?:offering|providing)\b[^.]{0,80}\b(?:functionality|features?)\b[^.]{0,60}\bto third parties\b[^.]{0,50}\b(?:prohibit\w*|forbid\w*|not permitted|not allowed|banned)\b/i,
      /\buse\b[^.]{0,60}\bover (?:a|the) (?:network|internet)\b[^.]{0,50}\b(?:prohibit\w*|forbid\w*|not permitted|not allowed|banned)\b/i,
      /\b(?:may|shall|must|will) not use\b[^.]{0,70}\bover (?:a|the) (?:network|internet)\b/i,
      frame(
        String.raw`\b${SHARED_BAN}\b[^.]{0,90}\b(?:available (?:to third parties )?over (?:a|the) (?:network|internet)|access\b[^.]{0,50}\b(?:over|via|through) (?:a|the) (?:network|internet)|as an? (?:hosted|managed) service|(?:functionality|features?)\b[^.]{0,60}\bto third parties)\b`,
      ),
      // Hosted-service verb/object frame (round 7): every
      // operate/run/use/host/deploy/offer/provide verb combined
      // with the hosted/managed/cloud/platform service object
      // in either order, plus the plural hosted-services noun
      // and services-to-third-parties object. A permission or
      // a docs description ("you may operate this software as
      // a hosted service", "offering a hosted service is
      // permitted", "this is a hosted service") has no ban
      // frame and stays CLEAR.
      // "You may not operate/run/use this software as a hosted
      // service." / "Operating this software as a hosted
      // service is prohibited." / "You may not provide/offer
      // hosted services using this software." / "You may not
      // use this software to provide services to third
      // parties." / "make this software available to others
      // as a cloud service" under a ban.
      /\b(?:may|shall|must|will) not (?:operate|run|use|host|deploy|offer|provide|make available|sell)\b[^.]{0,90}\bas (?:a |an |part of an? )?(?:hosted|managed|cloud|platform) service\b/i,
      /\b(?:operating|running|using|hosting|deploying|offering|providing)\b[^.]{0,90}\bas (?:a |an |part of an? )?(?:hosted|managed|cloud|platform) service\b[^.]{0,60}\b(?:prohibit\w*|forbid\w*|not permitted|not allowed|not authori[sz]ed|banned)\b/i,
      /\b(?:hosted|managed|cloud|platform) service (?:use|offering|deployment|access)(?: of [^.]{0,40}?)? (?:is|are) (?:strictly )?(?:prohibit\w*|forbid\w*|not permitted|not allowed|banned)\b/i,
      /\b(?:may|shall|must|will) not (?:provide|offer)\b[^.]{0,50}\b(?:hosted|managed|cloud|platform) services?\b/i,
      /\b(?:providing|offering) (?:hosted|managed|cloud|platform) services?\b[^.]{0,80}\b(?:prohibit\w*|forbid\w*|not permitted|not allowed|banned)\b/i,
      /\b(?:may|shall|must|will) not (?:provide|offer)\b[^.]{0,70}\bservices? to third parties\b/i,
      /\b(?:may|shall|must|will) not use\b[^.]{0,70}\bto (?:provide|offer)\b[^.]{0,60}\bservices? to third parties\b/i,
      /\b(?:providing|offering)\b[^.]{0,70}\bservices? to third parties\b[^.]{0,60}\b(?:prohibit\w*|forbid\w*|not permitted|not allowed|banned)\b/i,
      /\b(?:may|shall|must|will) not make\b[^.]{0,90}\bavailable to (?:others|third parties|any third party)\b[^.]{0,60}\bas (?:a |an )?(?:hosted|managed|cloud|platform) service\b/i,
      /\b(?:may|shall|must|will) not (?:operate|run|host|deploy)\b[^.]{0,70}\bfor third parties\b/i,
      /\b(?:operating|running|hosting|deploying)\b[^.]{0,70}\bfor third parties\b[^.]{0,60}\b(?:prohibit\w*|forbid\w*|not permitted|not allowed|banned)\b/i,
      frame(
        String.raw`\b${SHARED_BAN}\b[^.]{0,90}\b(?:as (?:a |an )?(?:hosted|managed|cloud|platform) service|(?:provide|offer|providing|offering)\b[^.]{0,60}\b(?:hosted|managed|cloud|platform) services?\b|services? to third parties|(?:operate|run|host|deploy|operating|running|hosting|deploying)\b[^.]{0,60}\bfor third parties)\b`,
      ),
      // Third-party access frame (round 7): the ban is on
      // letting others in, whatever verb carries it. A
      // permission ("you may allow third parties to access
      // this software", "third-party access is permitted")
      // has no ban frame and stays CLEAR.
      // "You may not allow others to access this software over
      // a network." / "You may not permit third-party access
      // to this software." / "Third-party access to this
      // software is prohibited." / "Access by third parties
      // is not permitted."
      /\b(?:may|shall|must|will) not (?:allow|permit) (?:others|third parties|any third party|anyone|any person|users|customers|any user)\b[^.]{0,60}\bto access\b/i,
      /\b(?:may|shall|must|will) not (?:allow|permit|grant|provide|give) (?:third[ -]party access|access (?:by|to) (?:third parties|others|any third party))\b/i,
      /\b(?:may|shall|must|will) not (?:allow|permit) (?:others|third parties|any third party|anyone|any person) access\b/i,
      /\bthird[ -]party access\b[^.]{0,60}\b(?:prohibit\w*|forbid\w*|not permitted|not allowed|not authori[sz]ed|banned)\b/i,
      /\baccess (?:by|to) (?:third parties|others|any third party)\b[^.]{0,60}\b(?:prohibit\w*|forbid\w*|not permitted|not allowed|banned)\b/i,
      /\b(?:allowing|permitting)\b[^.]{0,80}\b(?:to access|third[ -]party access|access (?:by|to) (?:third parties|others))\b[^.]{0,60}\b(?:prohibit\w*|forbid\w*|not permitted|not allowed|banned)\b/i,
      /\b(?:prohibit\w*|forbid\w*|not permitted|not allowed)\b[^.]{0,70}\b(?:third[ -]party access|access (?:by|to) (?:third parties|others)|allow\w* (?:others|third parties|anyone|users) [^.]{0,50} to access|permit\w* (?:others|third parties|anyone|users) [^.]{0,50} to access)\b/i,
      frame(
        String.raw`\b${SHARED_BAN}\b[^.]{0,90}\b(?:third[ -]party access|access (?:by|to) (?:third parties|others)|(?:allow|permit) (?:others|third parties|any third party|anyone|users)\b[^.]{0,60}\bto access)\b`,
      ),
      // Production/hosted use frame (round 7): the BUSL core
      // ban with the software noun or the environment noun in
      // the object slot, in either word order. A permission
      // ("production use is permitted", "you may use this
      // software in a production environment", "production
      // use is not prohibited" stripped as a double negation)
      // stays CLEAR.
      // "Production/hosted use of this software is prohibited."
      // "Use of this software in production is prohibited."
      // "Running this software in production is prohibited."
      // "You may not use this software in a production
      // environment." / "Use in a production environment is
      // prohibited."
      /\b(?:production|hosted) use(?: of [^.]{0,40}?)? (?:is|are) (?:strictly )?(?:prohibit\w*|forbid\w*|not permitted|not allowed|not authori[sz]ed|banned)\b/i,
      /\buse(?: of [^.]{0,40}?)? (?:in production|in (?:a |the |any )?production (?:environment|setting|context|system))\b[^.]{0,50}\b(?:prohibit\w*|forbid\w*|not permitted|not allowed|banned)\b/i,
      /\b(?:running|using|operating|deploying|hosting)\b[^.]{0,70}\b(?:in production|in (?:a |the |any )?production (?:environment|setting|context|system))\b[^.]{0,50}\b(?:prohibit\w*|forbid\w*|not permitted|not allowed|banned)\b/i,
      /\b(?:may|shall|must|will) not (?:use|run|operate|deploy|host)\b[^.]{0,70}\bin (?:a |the |any )?production (?:environment|setting|context|system)\b/i,
      /\b(?:may|shall|must|will|can) not be (?:used|run|operated|deployed|hosted)\b[^.]{0,60}\b(?:in production|in (?:a |the |any )?production (?:environment|setting|context|system)|as (?:a |an )?(?:hosted|managed|cloud|platform) service)\b/i,
      /\bnot (?:permitted|allowed|authori[sz]ed|licen[cs]ed) for (?:production|hosted) use\b/i,
      /\b(?:prohibit\w*|forbid\w*|not permitted|not allowed)\b[^.]{0,70}\b(?:production use|hosted use|use in (?:a )?production|production environment)\b/i,
      frame(
        String.raw`\b${SHARED_BAN}\b[^.]{0,90}\b(?:production use|hosted use|production (?:environment|setting|context)|(?:use|using|run|running|operate|operating|deploy\w*)\b[^.]{0,60}\bin production\b|as (?:a |an )?(?:hosted|managed|cloud|platform) service)\b`,
      ),
      // Beneficiary frame (round 8): the beneficiary noun is
      // customers/others/clients/the public next to third
      // parties, and the verb is deploy/host/operate/run in
      // modal, gerund, deployment-noun, prohibition-first, or
      // shared-covenant order. Permission and docs wording
      // ("you may deploy this software for customers",
      // "hosting for others is permitted", a deployment guide
      // for customers) has no ban frame and stays CLEAR.
      // "You may not deploy/operate/host this software for
      // customers/others." / "Hosting this software for
      // others is prohibited." / "Deployment for third
      // parties/customers is prohibited." / "You may not run
      // this software for the benefit of third parties."
      frame(
        String.raw`\b(?:may|shall|must|will) not (?:deploy|host|operate|run|use)\b[^.]{0,80}\bfor (?:the benefit of )?${BENEF}\b`,
      ),
      frame(
        String.raw`\b(?:hosting|deploying|operating|running)\b[^.]{0,80}\bfor (?:the benefit of )?${BENEF}\b[^.]{0,50}\b(?:prohibit\w*|forbid\w*|not permitted|not allowed|banned)\b`,
      ),
      frame(
        String.raw`\b(?:deployment|hosting)(?: of [^.]{0,40}?)? for (?:the benefit of )?${BENEF}\b[^.]{0,50}\b(?:prohibit\w*|forbid\w*|not permitted|not allowed|banned)\b`,
      ),
      frame(
        String.raw`\b(?:prohibit\w*|forbid\w*|not permitted|not allowed)\b[^.]{0,80}\b(?:deploy\w*|host\w*|operat\w*|run\w*|deployment|hosting)\b[^.]{0,70}\bfor (?:the benefit of )?${BENEF}\b`,
      ),
      frame(
        String.raw`\b${SHARED_BAN}\b[^.]{0,90}\b(?:deploy|host|operate|run|deploying|hosting|operating|running|deployment)\b[^.]{0,70}\bfor (?:the benefit of )?${BENEF}\b`,
      ),
      // Hosting/deployment noun subject (round 8): the noun
      // itself is the subject, with or without the of-phrase.
      // "Commercial hosting of this software is prohibited." /
      // "Hosted deployment of this software is prohibited." /
      // "Hosting of this software is prohibited." /
      // "Production deployment of this software is
      // prohibited." Permission ("hosting is permitted / not
      // prohibited") stays CLEAR.
      /\b(?:commercial hosting|hosted deployment|production deployment|hosting|deployment)(?: of [^.]{0,40}?)? (?:is|are) (?:strictly )?(?:prohibit\w*|forbid\w*|not permitted|not allowed|not authori[sz]ed|banned)\b/i,
      /\b(?:prohibit\w*|forbid\w*|not permitted|not allowed)\b[^.]{0,60}\b(?:commercial hosting|hosted deployment|production deployment|hosting of|deployment of)\b/i,
      frame(
        String.raw`\b${SHARED_BAN}\b[^.]{0,80}\b(?:commercial hosting|hosted deployment|production deployment|hosting of (?:this|the)|deployment of (?:this|the))\b`,
      ),
      // Hosted-basis / public-offering frame (round 8):
      // "You may not offer this software on a hosted basis." /
      // "Offering this software to the public over the
      // internet is prohibited." / "You may not offer this
      // software to the public."
      /\b(?:may|shall|must|will) not (?:offer|provide|make available)\b[^.]{0,80}\bon an? hosted basis\b/i,
      /\b(?:offering|providing|making available)\b[^.]{0,80}\bon an? hosted basis\b[^.]{0,50}\b(?:prohibit\w*|forbid\w*|not permitted|not allowed|banned)\b/i,
      /\b(?:may|shall|must|will) not (?:offer|provide|make available)\b[^.]{0,80}\bto the public\b/i,
      /\b(?:offering|providing|making available)\b[^.]{0,80}\bto the public\b[^.]{0,70}\b(?:over (?:a|the) (?:internet|network|web)\b[^.]{0,50})?(?:prohibit\w*|forbid\w*|not permitted|not allowed|banned)\b/i,
      frame(
        String.raw`\b${SHARED_BAN}\b[^.]{0,90}\b(?:on an? hosted basis|(?:offer|offering|provide|providing)\b[^.]{0,70}\bto the public)\b`,
      ),
      // Make-available / provide-access to a beneficiary
      // (round 8): the plain beneficiary object, no hosted-
      // service qualifier needed, under a ban frame.
      // "You may not make this software available to
      // customers/others." / "You may not provide access to
      // this software to customers." / "Making this software
      // available to others is prohibited."
      frame(
        String.raw`\b(?:may|shall|must|will) not make\b[^.]{0,90}\bavailable to ${BENEF}\b`,
      ),
      frame(String.raw`\bnot be made available to ${BENEF}\b`),
      frame(
        String.raw`\bmaking\b[^.]{0,90}\bavailable to ${BENEF}\b[^.]{0,50}\b(?:prohibit\w*|forbid\w*|not permitted|not allowed|banned)\b`,
      ),
      frame(
        String.raw`\b(?:may|shall|must|will) not (?:provide|offer|grant|give) access\b[^.]{0,80}\bto ${BENEF}\b`,
      ),
      frame(
        String.raw`\b(?:providing|offering|granting) access\b[^.]{0,80}\bto ${BENEF}\b[^.]{0,50}\b(?:prohibit\w*|forbid\w*|not permitted|not allowed|banned)\b`,
      ),
      frame(
        String.raw`\b(?:may|shall|must|will) not (?:provide|offer|grant|give) ${BENEF} access\b`,
      ),
      frame(
        String.raw`\b${SHARED_BAN}\b[^.]{0,90}\b(?:available to ${BENEF}|access\b[^.]{0,70}\bto ${BENEF})\b`,
      ),
      // Beneficiary-services frame (round 9): the service
      // object takes the same beneficiary nouns as deploy/
      // host above, not only third parties. "You may not use
      // this software to provide services to customers/
      // others." / "Providing services to others using this
      // software is prohibited." Permission ("you may provide
      // services to customers using this software") and docs
      // wording stay CLEAR.
      frame(
        String.raw`\b(?:may|shall|must|will) not (?:provide|offer)\b[^.]{0,70}\bservices? to ${BENEF}\b`,
      ),
      frame(
        String.raw`\b(?:may|shall|must|will) not use\b[^.]{0,80}\bto (?:provide|offer)\b[^.]{0,60}\bservices? to ${BENEF}\b`,
      ),
      frame(
        String.raw`\b(?:providing|offering)\b[^.]{0,70}\bservices? to ${BENEF}\b[^.]{0,60}\b(?:prohibit\w*|forbid\w*|not permitted|not allowed|banned)\b`,
      ),
      frame(
        String.raw`\b(?:may|shall|must|will) not (?:provide|offer) ${BENEF} (?:with )?services?\b`,
      ),
      frame(
        String.raw`\b(?:prohibit\w*|forbid\w*|not permitted|not allowed)\b[^.]{0,80}\bservices? to ${BENEF}\b`,
      ),
      frame(
        String.raw`\b${SHARED_BAN}\b[^.]{0,90}\b(?:provide|offer|providing|offering)\b[^.]{0,60}\bservices? to ${BENEF}\b`,
      ),
      // Service-bureau object (round 9): the classic
      // source-available term, as a noun subject, an as/in
      // object, or a gerund, under a ban frame. Permission
      // ("service bureau use is permitted / not prohibited",
      // "you may operate this software as a service bureau")
      // stays CLEAR.
      /\bservice[ -]bureau (?:use|operation|offering|deployment)(?: of [^.]{0,40}?)? (?:is|are) (?:strictly )?(?:prohibit\w*|forbid\w*|not permitted|not allowed|banned)\b/i,
      /\b(?:may|shall|must|will) not (?:operate|use|run|offer|provide|deploy|host)\b[^.]{0,80}\b(?:as|in|for) an? service[ -]bureau\b/i,
      /\b(?:may|shall|must|will) not use\b[^.]{0,70}\bservice[ -]bureau\b/i,
      /\b(?:operating|using|running|offering|providing|hosting|deploying)\b[^.]{0,80}\bservice[ -]bureau\b[^.]{0,60}\b(?:prohibit\w*|forbid\w*|not permitted|not allowed|banned)\b/i,
      /\buse (?:as|in) an? service[ -]bureau\b[^.]{0,50}\b(?:prohibit\w*|forbid\w*|not permitted|not allowed|banned)\b/i,
      /\b(?:prohibit\w*|forbid\w*|not permitted|not allowed)\b[^.]{0,70}\bservice[ -]bureau\b/i,
      frame(String.raw`\b${SHARED_BAN}\b[^.]{0,80}\bservice[ -]bureau\b`),
      // Cloud object (round 9): offer a cloud service (not
      // only as a cloud service), make available through a
      // cloud platform, and host/deploy in the cloud, in
      // modal, gerund, use-to, passive, or shared order.
      // Permission and deployment docs ("you may host this
      // software in the cloud", "cloud deployment guide")
      // stay CLEAR.
      /\buse\b[^.]{0,70}\bto (?:offer|provide)\b[^.]{0,50}\b(?:cloud|hosted|managed|platform) service\b[^.]{0,50}\b(?:prohibit\w*|forbid\w*|not permitted|not allowed|banned)\b/i,
      /\b(?:offering|providing) (?:an? )?(?:cloud|hosted|managed|platform) services?\b[^.]{0,80}\b(?:prohibit\w*|forbid\w*|not permitted|not allowed|banned)\b/i,
      frame(
        String.raw`\b${SHARED_BAN}\b[^.]{0,80}\b(?:offer|provide|offering|providing) (?:an? )?(?:cloud|hosted|managed|platform) services?\b`,
      ),
      /\b(?:may|shall|must|will) not make\b[^.]{0,90}\bavailable (?:through|via|on) (?:a|an|the|any) cloud (?:platform|service|provider|infrastructure|environment)\b/i,
      /\bmaking\b[^.]{0,90}\bavailable (?:through|via|on) (?:a|an|the|any) cloud (?:platform|service|provider|infrastructure|environment)\b[^.]{0,60}\b(?:prohibit\w*|forbid\w*|not permitted|not allowed|banned)\b/i,
      /\bnot be made available (?:through|via|on) (?:a|an|the|any) cloud (?:platform|service|provider|infrastructure|environment)\b/i,
      frame(
        String.raw`\b${SHARED_BAN}\b[^.]{0,90}\bavailable (?:through|via|on) (?:a|an|the|any) cloud (?:platform|service|provider|infrastructure|environment)\b`,
      ),
      /\b(?:may|shall|must|will) not (?:host|deploy|run|operate)\b[^.]{0,80}\b(?:in|on) the cloud\b/i,
      /\b(?:hosting|deploying|running|operating)\b[^.]{0,80}\b(?:in|on) the cloud\b[^.]{0,60}\b(?:prohibit\w*|forbid\w*|not permitted|not allowed|banned)\b/i,
      /\bcloud (?:hosting|deployment)(?: of [^.]{0,40}?)? (?:is|are) (?:strictly )?(?:prohibit\w*|forbid\w*|not permitted|not allowed|banned)\b/i,
      frame(
        String.raw`\b${SHARED_BAN}\b[^.]{0,90}\b(?:(?:host|deploy|hosting|deploying|running|operating)\b[^.]{0,70}\b(?:in|on) the cloud|cloud (?:hosting|deployment))\b`,
      ),
      // Remote-access object (round 9): the ban is on remote
      // access itself, by a beneficiary, or on providing or
      // allowing it, in any word order. Permission ("remote
      // access is permitted", "you may provide remote access
      // to customers", "no restriction on remote access")
      // stays CLEAR.
      frame(
        String.raw`\bremote access\b[^.]{0,70}\bby ${BENEF}\b[^.]{0,50}\b(?:prohibit\w*|forbid\w*|not permitted|not allowed|banned)\b`,
      ),
      /\bremote access(?: to [^.]{0,50}?)? (?:is|are) (?:strictly )?(?:prohibit\w*|forbid\w*|not permitted|not allowed|banned)\b/i,
      /\b(?:may|shall|must|will) not (?:provide|offer|grant|give|allow|permit) remote access\b/i,
      /\b(?:may|shall|must|will) not (?:allow|permit)\b[^.]{0,60}\bremote access\b/i,
      frame(
        String.raw`\b(?:may|shall|must|will) not (?:allow|permit) ${BENEF}\b[^.]{0,50}\bremote access\b`,
      ),
      /\b(?:providing|offering|granting|allowing|permitting)\b[^.]{0,70}\bremote access\b[^.]{0,60}\b(?:prohibit\w*|forbid\w*|not permitted|not allowed|banned)\b/i,
      frame(String.raw`\b${SHARED_BAN}\b[^.]{0,80}\bremote access\b`),
      // Beneficiary-access / hosted-instance frame (round 9):
      // external users and the other beneficiary nouns as
      // the accessing subject or the access-by object, and
      // the hosted instance/product object. Permission
      // ("external users may access a hosted instance",
      // "access by external users is permitted") stays CLEAR.
      frame(
        String.raw`(?<!\b(?:corporate|enterprise|commercial|business) )\b${BENEF} (?:may|shall|must|will) not (?:access|use|run|operate)\b`,
      ),
      frame(
        String.raw`\baccess (?:by|to) ${BENEF}\b[^.]{0,60}\b(?:prohibit\w*|forbid\w*|not permitted|not allowed|banned)\b`,
      ),
      frame(
        String.raw`\b(?:may|shall|must|will) not (?:allow|permit) ${BENEF}\b[^.]{0,60}\bto access\b`,
      ),
      /\b(?:may|shall|must|will) not (?:provide|offer|grant|give)\b[^.]{0,60}\bhosted (?:instance|product|offering|solution|platform)\b/i,
      // Hosted-product object (round 9): distribute/offer as
      // a hosted product, next to the as-a-hosted-service
      // frame above. Permission stays CLEAR.
      /\b(?:may|shall|must|will) not (?:distribute|offer|provide|sell|make available|deploy|host|operate|run|use)\b[^.]{0,90}\bas (?:a |an |part of an? )?(?:hosted|managed|cloud|platform) (?:product|offering|solution|platform|service)\b/i,
      /\b(?:distributing|offering|providing|selling|deploying|hosting|operating|running|using)\b[^.]{0,90}\bas (?:a |an |part of an? )?(?:hosted|managed|cloud|platform) (?:product|offering|solution|platform|service)\b[^.]{0,60}\b(?:prohibit\w*|forbid\w*|not permitted|not allowed|banned)\b/i,
      frame(
        String.raw`\b${SHARED_BAN}\b[^.]{0,90}\bas (?:a |an )?(?:hosted|managed|cloud|platform) (?:product|offering|solution|platform|service)\b`,
      ),
      // Elastic/SSPL service object (round 10): make
      // available as a (hosted) service, the classic
      // source-available wording, next to offer/provide as a
      // service above, in modal, gerund, passive,
      // prohibition-first, or shared order. Permission and
      // docs wording ("you may make this software available
      // as a service", "making it available as a service is
      // permitted / not prohibited", "designed to be made
      // available as a service") stays CLEAR.
      /\b(?:may|shall|must|will) not make\b[^.]{0,90}\bavailable as (?:a |an )?(?:hosted |managed |cloud |platform )?service(?: offering)?\b/i,
      /\bmaking\b[^.]{0,90}\bavailable as (?:a |an )?(?:hosted |managed |cloud |platform )?service(?: offering)?\b[^.]{0,60}\b(?:prohibit\w*|forbid\w*|not permitted|not allowed|banned)\b/i,
      /\bnot be made available as (?:a |an )?(?:hosted |managed |cloud |platform )?service(?: offering)?\b/i,
      /\b(?:prohibit\w*|forbid\w*|not permitted|not allowed)\b[^.]{0,90}\bmake\b[^.]{0,80}\bavailable as (?:a |an )?(?:hosted |managed |cloud |platform )?service\b/i,
      frame(
        String.raw`\b${SHARED_BAN}\b[^.]{0,90}\bavailable as (?:a |an )?(?:hosted |managed |cloud |platform )?service(?: offering)?\b`,
      ),
      // Used-to-provide frame (round 10): the passive and
      // use-to forms of the hosted-service object. "This
      // software may not be used to provide a hosted service
      // to others." / "Use of this software to provide a
      // hosted service is prohibited." Permission stays
      // CLEAR.
      /\b(?:may|shall|must|will|can) not be used to (?:provide|offer)\b[^.]{0,80}\b(?:hosted|managed|cloud|platform) services?\b/i,
      frame(
        String.raw`\b(?:may|shall|must|will|can) not be used to (?:provide|offer)\b[^.]{0,80}\bservices? to ${BENEF}\b`,
      ),
      /\buse(?: of [^.]{0,40}?)? to (?:provide|offer)\b[^.]{0,80}\b(?:hosted|managed|cloud|platform) services?\b[^.]{0,60}\b(?:prohibit\w*|forbid\w*|not permitted|not allowed|banned)\b/i,
      /\busing\b[^.]{0,90}\bto (?:provide|offer)\b[^.]{0,80}\b(?:hosted|managed|cloud|platform) services?\b[^.]{0,50}\b(?:prohibit\w*|forbid\w*|not permitted|not allowed|banned)\b/i,
      /\b(?:may|shall|must|will) not use\b[^.]{0,90}\bto (?:provide|offer) (?:a |an )?(?:hosted|managed|cloud|platform) services?\b/i,
      frame(
        String.raw`\b${SHARED_BAN}\b[^.]{0,90}\b(?:be used to (?:provide|offer)|use\b[^.]{0,60}\bto (?:provide|offer))\b[^.]{0,70}\b(?:hosted|managed|cloud|platform) services?\b`,
      ),
      // On-behalf-of beneficiary (round 10): the beneficiary
      // sits after "on behalf of", next to "for the benefit
      // of" above, with a generic beneficiary noun (a named
      // party after the preposition is excluded-party).
      // "You may not run/operate/host/deploy this software
      // on behalf of third parties/customers." Permission
      // ("you may operate this software on behalf of
      // customers", Apache's "on behalf of the Licensor")
      // stays CLEAR.
      frame(
        String.raw`\b(?:may|shall|must|will) not (?:run|operate|host|deploy|use|offer|provide)\b[^.]{0,90}\bon behalf of ${BENEF}\b`,
      ),
      frame(
        String.raw`\b(?:running|operating|hosting|deploying|using)\b[^.]{0,90}\bon behalf of ${BENEF}\b[^.]{0,50}\b(?:prohibit\w*|forbid\w*|not permitted|not allowed|banned)\b`,
      ),
      frame(
        String.raw`\b(?:operation|hosting|deployment|use)(?: of [^.]{0,40}?)? on behalf of ${BENEF}\b[^.]{0,50}\b(?:prohibit\w*|forbid\w*|not permitted|not allowed|banned)\b`,
      ),
      frame(
        String.raw`\b(?:prohibit\w*|forbid\w*|not permitted|not allowed)\b[^.]{0,90}\bon behalf of ${BENEF}\b`,
      ),
      frame(String.raw`\b${SHARED_BAN}\b[^.]{0,90}\bon behalf of ${BENEF}\b`),
      // Offering-for-use-by beneficiary (round 10): "You may
      // not offer/provide this software for use by third
      // parties." / "Offering this software for use by third
      // parties is prohibited." Permission stays CLEAR.
      frame(
        String.raw`\b(?:may|shall|must|will) not (?:offer|provide|make available|distribute|host|deploy)\b[^.]{0,90}\bfor use by ${BENEF}\b`,
      ),
      frame(
        String.raw`\b(?:offering|providing|making available|distributing|hosting|deploying)\b[^.]{0,90}\bfor use by ${BENEF}\b[^.]{0,50}\b(?:prohibit\w*|forbid\w*|not permitted|not allowed|banned)\b`,
      ),
      frame(
        String.raw`\b(?:prohibit\w*|forbid\w*|not permitted|not allowed)\b[^.]{0,90}\bfor use by ${BENEF}\b`,
      ),
      frame(String.raw`\b${SHARED_BAN}\b[^.]{0,90}\bfor use by ${BENEF}\b`),
      // Hosted-access object (round 10): the access noun
      // takes a hosted qualifier, next to the remote-access
      // object above, in modal, gerund, noun-subject,
      // prohibition-first, or shared order. "You may not
      // offer/provide hosted access." / "Hosted access to
      // this software by third parties is prohibited."
      // Permission ("you may provide hosted access", "hosted
      // access is permitted / not prohibited") stays CLEAR.
      /\b(?:may|shall|must|will) not (?:offer|provide|grant|give|allow|permit)\b[^.]{0,70}\b(?:hosted|managed|cloud|platform) access\b/i,
      /\b(?:offering|providing|granting|giving|allowing|permitting)\b[^.]{0,80}\b(?:hosted|managed|cloud|platform) access\b[^.]{0,60}\b(?:prohibit\w*|forbid\w*|not permitted|not allowed|banned)\b/i,
      /\b(?:hosted|managed|cloud|platform) access\b[^.]{0,80}\b(?:prohibit\w*|forbid\w*|not permitted|not allowed|not authori[sz]ed|banned)\b/i,
      /\b(?:prohibit\w*|forbid\w*|not permitted|not allowed)\b[^.]{0,80}\b(?:hosted|managed|cloud|platform) access\b/i,
      frame(
        String.raw`\b${SHARED_BAN}\b[^.]{0,80}\b(?:hosted|managed|cloud|platform) access\b`,
      ),
      // Provide-beneficiary-with-access (round 10): the
      // with-access twin of provide-access-to and
      // provide-beneficiary-access above. "You may not
      // provide third parties/customers with access to this
      // software." Permission stays CLEAR.
      frame(
        String.raw`\b(?:may|shall|must|will) not (?:provide|offer|grant|give) ${BENEF} with access\b`,
      ),
      frame(
        String.raw`\b(?:providing|offering|granting|giving) ${BENEF} with access\b[^.]{0,60}\b(?:prohibit\w*|forbid\w*|not permitted|not allowed|banned)\b`,
      ),
      frame(
        String.raw`\b(?:prohibit\w*|forbid\w*|not permitted|not allowed)\b[^.]{0,90}\b(?:provide|offer|grant|give) ${BENEF} with access\b`,
      ),
      frame(
        String.raw`\b${SHARED_BAN}\b[^.]{0,90}\b(?:provide|offer|grant|give|providing|offering|granting|giving) ${BENEF} with access\b`,
      ),
      // Interact-over-network object (round 10, the SSPL
      // shape): third parties interacting with the software
      // over a network, in allow/permit, beneficiary-subject,
      // gerund, noun, prohibition-first, or shared order.
      // Permission and docs wording ("users may interact
      // with this software over the internet", "designed for
      // third parties to interact over a network", GPL's
      // "interaction through a network will apply") stays
      // CLEAR.
      frame(
        String.raw`\b(?:may|shall|must|will) not (?:allow|permit) (?:${BENEF}|users|anyone|any person|any user)\b[^.]{0,70}\bto interact with\b[^.]{0,70}\b(?:over|via|through) (?:a|the) (?:network|internet|web)\b`,
      ),
      frame(
        String.raw`\b(?:${BENEF}|users|anyone) (?:may|shall|must|will) not interact with\b[^.]{0,70}\b(?:over|via|through) (?:a|the) (?:network|internet|web)\b`,
      ),
      /\b(?:may|shall|must|will) not interact with\b[^.]{0,80}\b(?:over|via|through) (?:a|the) (?:network|internet|web)\b/i,
      /\b(?:allowing|permitting)\b[^.]{0,90}\bto interact with\b[^.]{0,70}\b(?:over|via|through) (?:a|the) (?:network|internet|web)\b[^.]{0,50}\b(?:prohibit\w*|forbid\w*|not permitted|not allowed|banned)\b/i,
      /\b(?:interaction|interacting) with\b[^.]{0,80}\b(?:over|via|through) (?:a|the) (?:network|internet|web)\b[^.]{0,50}\b(?:prohibit\w*|forbid\w*|not permitted|not allowed|banned)\b/i,
      /\bthird[ -]party interaction\b[^.]{0,80}\b(?:over|via|through) (?:a|the) (?:network|internet|web)\b[^.]{0,50}\b(?:prohibit\w*|forbid\w*|not permitted|not allowed|banned)\b/i,
      /\b(?:prohibit\w*|forbid\w*|not permitted|not allowed)\b[^.]{0,90}\binteract\w*\b[^.]{0,70}\b(?:over|via|through) (?:a|the) (?:network|internet|web)\b/i,
      frame(
        String.raw`\b${SHARED_BAN}\b[^.]{0,90}\binteract\w*\b[^.]{0,70}\b(?:over|via|through) (?:a|the) (?:network|internet|web)\b`,
      ),
      // Multi-tenant object (round 10): the standard
      // source-available term as an environment/use/
      // configuration object, in modal, passive, gerund,
      // noun-subject, prohibition-first, or shared order.
      // Permission and docs wording ("designed for
      // multi-tenant use", "you may deploy this software in
      // a multi-tenant environment", "multi-tenant use is
      // permitted / not prohibited") stays CLEAR.
      /\b(?:may|shall|must|will) not (?:use|deploy|host|run|operate|offer|provide)\b[^.]{0,90}\bmulti[ -](?:tenant|tenancy)\b/i,
      /\b(?:may|shall|must|will|can) not be (?:used|deployed|hosted|run|operated)\b[^.]{0,80}\bmulti[ -](?:tenant|tenancy)\b/i,
      /\bmulti[ -](?:tenant|tenancy) (?:use|deployment|hosting|operation|access|environment|configuration)(?: of [^.]{0,40}?)? (?:is|are) (?:strictly )?(?:prohibit\w*|forbid\w*|not permitted|not allowed|banned)\b/i,
      /\b(?:use|deployment|hosting|operation)(?: of [^.]{0,40}?)? in (?:a |an |any )?multi[ -]tenant (?:environment|configuration|setting|deployment|setup)\b[^.]{0,50}\b(?:prohibit\w*|forbid\w*|not permitted|not allowed|banned)\b/i,
      /\b(?:using|deploying|hosting|operating|running)\b[^.]{0,90}\bmulti[ -](?:tenant|tenancy)\b[^.]{0,60}\b(?:prohibit\w*|forbid\w*|not permitted|not allowed|banned)\b/i,
      /\b(?:prohibit\w*|forbid\w*|not permitted|not allowed)\b[^.]{0,80}\bmulti[ -](?:tenant|tenancy)\b/i,
      frame(
        String.raw`\b${SHARED_BAN}\b[^.]{0,80}\bmulti[ -](?:tenant|tenancy)\b`,
      ),
    ],
  },
  {
    id: "mismatch",
    severity: "review",
    title: "Metadata declares a standard license but the text restricts more",
    why: "package.json, pyproject.toml, or Cargo.toml declares a standard SPDX license while the LICENSE text contains exclusions or restrictions. Anything trusting metadata alone will misreport this dependency as clean.",
    fix: "Trust the text, not the metadata. Ask the maintainer to fix the declaration, and gate on the text until they do.",
    patterns: [],
  },
  {
    id: "missing-license",
    severity: "review",
    title: "No license file found (UNKNOWN)",
    why: "Without a license file there is no grant to rely on. clausegate reports UNKNOWN as REVIEW and never guesses CLEAR.",
    fix: "Ask the maintainer to add a license file, or do not adopt the code.",
    patterns: [],
  },
  {
    id: "expired-allowlist",
    severity: "review",
    title: "Allowlist entry expired",
    why: "An allow entry past its expiry no longer suppresses the finding. Expiry forces a fresh human decision instead of a permanent silent waiver.",
    fix: "Re-review the finding. Renew the allow entry with a new expiry and rationale, or remove the dependency.",
    patterns: [],
  },
  {
    id: "invalid-allowlist",
    severity: "review",
    title: "Allowlist entry missing owner, expiry, or rationale",
    why: "Allow entries require an owner, an expiry date, and a rationale. An entry without them suppresses nothing.",
    fix: "Add owner, expiry (YYYY-MM-DD), and rationale to the allow entry in clausegate.json.",
    patterns: [],
  },
];

export function ruleById(id: string): RuleDef | undefined {
  return RULES.find((rule) => rule.id === id);
}

/** Standard SPDX identifiers that count as a clean declaration. */
export const STANDARD_SPDX = new Set([
  "MIT",
  "ISC",
  "Apache-2.0",
  "BSD-2-Clause",
  "BSD-3-Clause",
  "GPL-2.0",
  "GPL-2.0-only",
  "GPL-2.0-or-later",
  "GPL-3.0",
  "GPL-3.0-only",
  "GPL-3.0-or-later",
  "LGPL-2.1",
  "LGPL-2.1-only",
  "LGPL-2.1-or-later",
  "LGPL-3.0",
  "LGPL-3.0-only",
  "LGPL-3.0-or-later",
  "AGPL-3.0",
  "AGPL-3.0-only",
  "AGPL-3.0-or-later",
  "MPL-2.0",
  "Unlicense",
  "CC0-1.0",
  "0BSD",
  "Zlib",
]);

/**
 * Fingerprints of verbatim standard licenses. Detection is reported
 * as evidence; a fingerprint never suppresses a restriction finding.
 */
export const FINGERPRINTS: { kind: string; phrases: string[] }[] = [
  {
    kind: "MIT",
    phrases: [
      "Permission is hereby granted, free of charge",
      "The above copyright notice and this permission notice shall be included",
    ],
  },
  {
    kind: "Apache-2.0",
    phrases: ["Apache License", "Version 2.0, January 2004"],
  },
  {
    kind: "BSD",
    phrases: ["Redistribution and use in source and binary forms"],
  },
  {
    kind: "GPL",
    phrases: ["GNU GENERAL PUBLIC LICENSE"],
  },
  {
    kind: "LGPL",
    phrases: ["GNU LESSER GENERAL PUBLIC LICENSE"],
  },
  {
    kind: "MPL-2.0",
    phrases: ["Mozilla Public License Version 2.0"],
  },
  {
    kind: "ISC",
    phrases: [
      "Permission to use, copy, modify, and/or distribute this software",
    ],
  },
];

/**
 * Standard-clause spans that must never be flagged, stripped at
 * clause level before patterns run: only the standard span is cut,
 * the rest of the line is still scanned, so a bespoke restriction
 * sharing a line or paragraph with "AS IS" / warranty / patent
 * language is not hidden. The Apache patent-termination clause is
 * the classic false positive for exclusion scanners, and trademark
 * carve-outs ("No rights in or to the trademarks ... are granted")
 * are benign only when the object really is a trademark, trade
 * name, service mark, product name, logo, or brand.
 */
export const STANDARD_CLAUSE_STRIPS: RegExp[] = [
  /patent[^.;]{0,80}terminat\w*/gi,
  /terminat\w*[^.;]{0,80}patent/gi,
  /provided\s+"as is"/gi,
  /without warranty of any kind/gi,
  /shall not use the trade names[^.;,]*/gi,
  // Trademark/patent carve-outs are benign only when the object
  // really is a trademark, trade name, service mark, product
  // name, logo, brand, or patent portfolio. The object must sit
  // in the object slot of the frame, so "does not grant any
  // rights to use the software" and "does not grant any rights
  // to Northwind" are never stripped.
  // "does not grant permission to use the trade names, ..."
  // "does not grant any rights to use the Licensor's trademarks"
  // "does not grant any rights in the trademarks, service marks,
  // or logos of any Contributor" (MPL-2.0)
  // "does not grant any rights to the Licensor's patent portfolio"
  /does not grant (any )?(rights|permission|a license|the license)?\s*(to use |in or to |in |to |under )?(the )?(licensor'?s |author'?s |contributor'?s |owner'?s |copyright holder'?s )?(trade ?names?|trademarks?|service marks?|product names?|logos?|brands?|patent portfolio|patents?)(,\s*(trademarks?|service marks?|product names?|trade ?names?|logos?|brands?))*(,?\s*or\s+(product names?|trademarks?|service marks?|trade ?names?|logos?|brands?))?(\s+of [^.;,]{0,40})?/gi,
  /\bno rights (in or to|in|to) the (trademarks?|trade ?names?|service marks?|product names?|logos?|brands?|patent portfolio|patents?)(\s+of [^.;,]{0,40}?)?(\s+(are|is)\s+granted)?(\s+by this licen[cs]e)?/gi,
  /\bnothing (in this licen[cs]e\s+)?grants?[^.;,]{0,60}\b(trademarks?|trade ?names?|service marks?|product names?|logos?|brands?)\b/gi,
  // "No trademark or patent rights held by Affirmer are waived" (CC0)
  /\bno (trademark|trade ?name|service mark|product name|logo|brand)( or patent)? rights?\b[^.;,]{0,60}\b(granted|conferred|waived)\b/gi,
  // "may/shall/must not use the trademarks/trade names ..."
  /\b(may|shall|must) not use the (trade ?names?|trademarks?|service marks?|product names?|logos?|brands?)\b[^.;,]*/gi,
  // Benign double negations: a clause that says the license does
  // NOT prohibit/forbid/restrict/limit/exclude/deny something is
  // a permission, not a ban. Strip to the end of the clause; a
  // semicolon or a but/however contrast keeps the following
  // clause scannable, so a real exclusion after the permission
  // still flags. Note the asymmetry: "does not prohibit/forbid"
  // is a permission and is stripped, while "does not permit/
  // allow/authorize" is a ban (the negated-permit frame above)
  // and is never stripped.
  // "Nothing in this license prohibits use for machine learning."
  // "Nothing herein forbids crawling." / "Nothing stops you
  // from offering a competing service."
  // "This license does not forbid training AI models."
  // "Nothing herein shall be construed to prohibit scraping."
  // "Use is not restricted/limited to academic purposes."
  /\bnothing (?:herein |in this (?:licen[cs]e|agreement|document) )?(?:shall |will )?(?:prohibits?|forbids?|restricts?|limits?|prevents?|stops?|bars?|excludes?|denies|deny|refuses?)\b(?:(?!\bbut\b|\bhowever\b)[^.;])*/gi,
  /\bdoes not (?:prohibit|forbid|restrict|limit|prevent|stop|bar|exclude|deny|refuse)\b(?:(?!\bbut\b|\bhowever\b)[^.;])*/gi,
  /\bnot intended to (?:prohibit|forbid|restrict|limit|prevent|exclude|deny)\b(?:(?!\bbut\b|\bhowever\b)[^.;])*/gi,
  // Construed-to frame: "nothing herein shall be construed to
  // prohibit/forbid/restrict ...", "shall not be construed as
  // prohibiting/excluding/limiting ..." (GPL's "shall be
  // construed as excluding or limiting" is the same shape).
  /\b(?:nothing (?:herein |in this (?:licen[cs]e|agreement|document) )?(?:shall |will )?be construed|shall not be construed|will not be construed|not be construed) (?:to|as) (?:prohibit\w*|forbid\w*|restrict\w*|limit\w*|prevent\w*|bar\w*|exclud\w*|deny\w*|denying)\b(?:(?!\bbut\b|\bhowever\b)[^.;])*/gi,
  // Negated restriction-to frame: "use is not restricted to
  // academic purposes", "this software is not limited/confined
  // to research use". Only the negated form is stripped; the
  // positive "restricted to academic use" still flags.
  /\bnot (?:restricted|limited|confined) to\b(?:(?!\bbut\b|\bhowever\b)[^.;])*/gi,
  // "No provision of this license bars/prohibits/forbids ..."
  /\bno (?:provision|part|term) (?:of|in) this (?:licen[cs]e|agreement|document) (?:prohibits?|forbids?|restricts?|limits?|prevents?|bars?|excludes?|denies)\b(?:(?!\bbut\b|\bhowever\b)[^.;])*/gi,
  // "You are not prohibited/forbidden/barred/prevented from
  // offering a competing service / training models."
  /\bnot (?:prohibited|forbidden|barred|prevented|restricted) from\b(?:(?!\bbut\b|\bhowever\b)[^.;])*/gi,
  // Noun-form double negation (round 5): "There is no
  // prohibition/ban/restriction/limitation on crawling this
  // repository / training / commercial use." is a permission.
  // Strip to the clause end; a but/however contrast keeps a
  // real ban after the permission scannable.
  /\bthere is no (?:prohibition|ban|restriction|limitation|bar) on\b(?:(?!\bbut\b|\bhowever\b)[^.;])*/gi,
  /\bno (?:prohibition|ban|restriction|limitation) on (?:crawling|scraping|training|commercial|business|competing|production|hosted|automated|saas|software-as-a-service|network|data[ -]mining|military|government|defense|defence|third[ -]party|hosting|deployment|enterprise|corporate|remote|cloud|service|multi[ -]tenant|internal|external|making|providing|offering|interaction|interacting)\b(?:(?!\bbut\b|\bhowever\b)[^.;])*/gi,
  // Subject-form double negation (round 6 MED): "<activity> is
  // not prohibited/forbidden/banned/restricted" is a
  // permission, whatever the activity subject is. "Training
  // models on this software is not prohibited." / "Crawling
  // this repository is not prohibited." / "Commercial use is
  // not prohibited." The head span is tempered so it cannot
  // swallow an earlier real ban in the same sentence ("training
  // is prohibited and crawling is not prohibited" strips only
  // the second clause), and the tail stops at but/however/
  // except/other-than so a real ban or a named-party exception
  // after the permission still flags. Note the asymmetry:
  // "is not permitted/allowed/authorized" is a ban and is
  // never stripped.
  /(?:^|[.;,]\s+|\b(?:and|but)\s+)(?:(?!\bbut\b|\bhowever\b|\b(?:prohibited|forbidden|banned|not)\b)[^.;]){1,100}?\b(?:is|are|was|were) not (?:prohibited|forbidden|banned|restricted)\b(?:(?!\bbut\b|\bhowever\b|\bexcept\b|\bother than\b|\band\b)[^.;,])*/gi,
  /\b(?:shall|will|may) not be (?:prohibited|forbidden|banned)\b(?:(?!\bbut\b|\bhowever\b|\bexcept\b|\bother than\b|\band\b)[^.;,])*/gi,
  // "This license is not void as to X" affirms the grant; only
  // the affirmative void-as-to frame is an exclusion.
  /\bnot (?:be )?void\b(?:(?!\bbut\b|\bhowever\b|\bexcept\b)[^.;,])*/gi,
  /\b(?:imposes|places|contains) no (?:prohibition|ban|restriction|limitation) on\b(?:(?!\bbut\b|\bhowever\b)[^.;])*/gi,
  /\bno (?:prohibition|ban|restriction|limitation) is (?:placed|imposed) on\b(?:(?!\bbut\b|\bhowever\b)[^.;])*/gi,
  // Explicit permission to compete is not a no-competing-use
  // ban: "you may build products that compete with us". The
  // tempered span refuses to cross a "not", so "you may use
  // this software but may not compete" is never stripped.
  /\b(?:you|users?|licensees?|anyone|everyone) (?:may|can|are free to|is free to|are permitted to|is permitted to)\b(?:(?!\bnot\b)[^.;]){0,180}?\b(?:compete|competing|competes)\b[^.;]*/gi,
  /\bfree to\b(?:(?!\bnot\b)[^.;]){0,60}?\bcompet\w*\b[^.;]*/gi,
];
