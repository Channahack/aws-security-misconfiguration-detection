"""Plain-English explanations grounded in how the saved models were trained."""

from __future__ import annotations

import pandas as pd
from sklearn.inspection import permutation_importance

from src.data_loader import PROJECT_ROOT, held_out_test, model_feature_frame
from src.model_service import load_model

FEATURE_GUIDE = {
    "entity_type": "Whether the identity is an IAM user or an IAM role.",
    "environment": "The synthetic environment: dev, staging, sandbox or prod.",
    "num_statements": "How many statements are in the policy document.",
    "num_allow": "How many statements use Effect Allow.",
    "num_deny": "How many statements use Effect Deny.",
    "has_wildcard_action": "A statement uses an action wildcard such as * or s3:*. The flag does not read Effect, so Deny can set it as well as Allow.",
    "has_wildcard_resource": "A statement uses Resource *. The flag does not read Effect, so Deny can set it as well as Allow.",
    "has_full_admin": "An Allow statement grants Action * on Resource *, which is administrator access.",
    "has_public_principal": "A statement trusts Principal *, so it is not limited to one account.",
    "has_passrole_wildcard": "iam:PassRole is allowed on every resource.",
    "priv_esc_action_count": "Count of actions that can be used to expand one's own privileges.",
    "has_mfa_condition": "A statement condition checks aws:MultiFactorAuthPresent.",
    "has_ip_condition": "A statement condition restricts aws:SourceIp.",
    "has_encryption_condition": "A statement condition refers to server-side encryption.",
    "num_conditions": "How many statements carry a Condition block.",
    "uses_notaction": "A statement uses NotAction, which allows every action except those listed.",
    "total_action_count": "How many actions are named across the policy.",
    "cross_account_trust": "A principal names another AWS account.",
    "mfa_enabled": "The synthetic account context says MFA is enabled for this identity.",
    "access_key_age_days": "How many days old the synthetic access key is.",
    "is_prod": "1 when the environment is prod. This repeats information already present in environment.",
}

RISK_EXAMPLES = (
    {
        "title": "Administrator access",
        "text": (
            "Action * on Resource * lets the identity call every API on every resource "
            "the account can reach. One stolen key then becomes a full account compromise."
        ),
    },
    {
        "title": "Public principal",
        "text": (
            "Principal * means the trust is not limited to a known account. "
            "Anyone who can invoke the API may be able to assume the role."
        ),
    },
    {
        "title": "PassRole on every resource",
        "text": (
            "iam:PassRole with Resource * can let an identity hand a more powerful role "
            "to a service and then act through that service."
        ),
    },
    {
        "title": "Privilege-escalation actions",
        "text": (
            "Actions such as attaching a new policy or creating a policy version can turn "
            "a narrow role into an administrator. The heuristic adds 20 points once, "
            "however many of these actions appear."
        ),
    },
    {
        "title": "MFA disabled",
        "text": (
            "A key or password without MFA can be reused by anyone who steals it. "
            "The heuristic treats disabled MFA as extra exposure, especially beside a powerful policy."
        ),
    },
)

MODEL_EXPLANATIONS = {
    "Logistic Regression": {
        "how": (
            "Logistic regression gives every extracted feature a weight and adds those "
            "weights up. If the total crosses the decision threshold, the profile is "
            "flagged as misconfigured. A positive weight pushes a profile toward "
            "misconfigured. A negative weight pushes it toward compliant."
        ),
        "strengths": (
            "The weights can be read one feature at a time. On this project the saved "
            "model does not memorise the training profiles: its training accuracy stays "
            "below a perfect score. In cross-validation it has the highest precision, "
            "so a profile it flags is very often misconfigured in the synthetic labels."
        ),
        "limitations": (
            "After scaling, it treats the features as an additive score. It does not "
            "build fresh if-this-then-that interactions beyond the features already "
            "extracted. Its cross-validation recall is the lowest of the four models, "
            "so it misses more real misconfigurations than the others."
        ),
        "why_useful": (
            "IAM review often starts from a short list of dangerous flags. A weighted "
            "score matches that habit and gives a security analyst a number they can "
            "compare with the separate heuristic risk score."
        ),
        "preference": (
            "Prefer it when the priority is fewer false alarms. It is a weaker choice "
            "when the priority is to miss as few misconfigurations as possible."
        ),
    },
    "Decision Tree": {
        "how": (
            "A decision tree asks a sequence of yes/no questions about the features, "
            "such as whether administrator access is present. Each profile follows one "
            "path and ends in a leaf labelled compliant or misconfigured."
        ),
        "strengths": (
            "A single tree can be explained as a set of rules. The saved tree is also "
            "balanced with class_weight so the smaller misconfigured class influences "
            "the splits. Its cross-validation recall is higher than logistic regression."
        ),
        "limitations": (
            "The saved tree reaches perfect accuracy on the training profiles, which "
            "means it has memorised them. A small change in the data can grow a "
            "different tree. It has the lowest cross-validation F1 of the four models."
        ),
        "why_useful": (
            "It is useful when a reviewer wants to see the kinds of questions that "
            "separate the synthetic classes. It is a teaching model more than the "
            "strongest detector in this comparison."
        ),
        "preference": (
            "Prefer it only when a single readable rule set matters more than measured "
            "detection performance. It is not the best measured choice for reducing "
            "missed threats or for reducing false alarms."
        ),
    },
    "Random Forest": {
        "how": (
            "A random forest grows many decision trees. Each tree sees a random subset "
            "of training profiles and a random subset of features. The trees vote, and "
            "the majority vote is the prediction. The score is the fraction of trees "
            "that voted misconfigured."
        ),
        "strengths": (
            "It has the highest mean cross-validation F1 and the highest mean "
            "cross-validation recall. Its cross-validation accuracy is tied with "
            "gradient boosting. Averaging many trees is usually more stable than "
            "trusting one tree."
        ),
        "limitations": (
            "The saved forest also reaches perfect training accuracy, so individual "
            "trees can memorise training profiles. A vote is harder to explain than "
            "one rule or one set of weights. Its F1 lead over gradient boosting is "
            "smaller than its own fold-to-fold F1 standard deviation, so the lead is "
            "not evidence of statistical superiority. On the held-out split, gradient "
            "boosting can rank higher."
        ),
        "why_useful": (
            "It is a reasonable default when the goal is a balance of missed threats "
            "and false alarms, because that is what the training-set cross-validation "
            "F1 measured. The held-out split should still be read beside it."
        ),
        "preference": (
            "Prefer it for balanced cross-validation performance and for finding a "
            "larger share of misconfigurations. Prefer logistic regression instead "
            "when false alarms are the main cost, or when the audience needs one "
            "weight per feature."
        ),
    },
    "Gradient Boosting": {
        "how": (
            "Gradient boosting builds trees one after another. Each new tree focuses "
            "on the profiles the earlier trees got wrong. The final score adds the "
            "trees together and the threshold turns that score into a yes or no."
        ),
        "strengths": (
            "Its cross-validation accuracy ties random forest. Its cross-validation "
            "precision is second only to logistic regression, and its F1 standard "
            "deviation is the smallest, so the five folds agreed more closely. On "
            "this held-out split it is competitive and can lead on F1."
        ),
        "limitations": (
            "Boosting can chase noise if it is allowed to keep adding trees. The saved "
            "model uses 100 trees and a learning rate of 0.1, and it was not given a "
            "class weight, so the larger compliant class had more influence during "
            "training. The sequence of trees is difficult to narrate. A strong result "
            "on one 200-profile split is not a second chance to pick a winner."
        ),
        "why_useful": (
            "It is useful when you want a detector that stays precise while still "
            "recovering more misconfigurations than logistic regression did in "
            "cross-validation."
        ),
        "preference": (
            "Prefer it when you want high precision with more stable cross-validation "
            "folds than the forest. It is less attractive when an analyst needs a "
            "simple explanation of one decision."
        ),
    },
}

METRIC_GUIDE = {
    "Accuracy": "How often the model gives the correct answer across compliant and misconfigured profiles.",
    "Precision": "How many flagged configurations are actually misconfigured.",
    "Recall": "How many real misconfigurations the model successfully identifies.",
    "F1": "A combined measure of precision and recall. It falls if the model either misses threats or raises many false alarms.",
}

ERROR_GUIDE = {
    "false_positive": (
        "A false positive is a compliant profile that the model flags. "
        "In a security team this is a false alarm: an analyst spends time on a policy that the synthetic label treats as acceptable."
    ),
    "false_negative": (
        "A false negative is a misconfigured profile that the model calls compliant. "
        "In a security team this is a missed threat: an overly permissive identity stays in place because nobody was asked to review it."
    ),
}


def model_explanation(model_name: str) -> dict:
    try:
        return MODEL_EXPLANATIONS[model_name]
    except KeyError as exc:
        raise KeyError(f"No explanation is written for '{model_name}'.") from exc


def prediction_narrative(prediction: int, score: float | None, threshold: float) -> str:
    label = "misconfigured" if int(prediction) == 1 else "compliant"
    if score is None:
        return f"The model predicts this profile is {label}."
    relation = "at or above" if score >= threshold else "below"
    return (
        f"The model predicts this profile is {label}. "
        f"Its misconfiguration score is {score:.3f}, which is {relation} the decision threshold of {threshold:.2f}. "
        "This score comes from the model. It is not a calibrated probability that a real AWS account is exposed."
    )


def security_summary(
    *,
    model_name: str,
    assessed: int,
    flagged: int,
    high_or_critical: int,
    metrics: dict | None,
    scope_is_benchmark: bool,
    threshold_adjusted: bool,
) -> str:
    rate = 0 if assessed == 0 else flagged / assessed
    parts = [
        f"Using {model_name}, {flagged} of {assessed} profiles are flagged as misconfigured "
        f"({rate:.1%}).",
        f"{high_or_critical} of the assessed profiles sit in the High or Critical heuristic band.",
    ]
    if threshold_adjusted:
        parts.append(
            "These counts use a custom decision threshold, so they are not the default 0.50 benchmark."
        )
    if metrics is None:
        parts.append("Ground-truth labels are not available, so accuracy is not calculated.")
    else:
        parts.append(
            f"Where synthetic labels exist, accuracy is {metrics['accuracy']:.1%} and "
            f"F1 is {metrics['f1']:.3f}. The model misses {metrics['false_negative']} "
            f"misconfigured profiles and raises {metrics['false_positive']} false alarms."
        )
        if not scope_is_benchmark:
            parts.append(
                "This view includes training profiles, so those figures are not the dissertation benchmark."
            )
    parts.append(
        "The risk band is a separate heuristic. A high band does not by itself mean the model made that decision."
    )
    return " ".join(parts)


def accuracy_caveat(metrics: pd.DataFrame) -> str:
    """Explain, from the live table, why the highest accuracy is not automatically best."""
    learned = metrics[metrics["Model"] != "Rule-based baseline"].copy()
    if learned.empty:
        return "No model metrics are available."
    compliant = int(learned["True negatives"].iloc[0] + learned["False positives"].iloc[0])
    misconfigured = int(learned["True positives"].iloc[0] + learned["False negatives"].iloc[0])
    majority = compliant / (compliant + misconfigured)
    best_accuracy = learned.sort_values(["Accuracy", "Recall"], ascending=False).iloc[0]
    fewest_misses = learned.sort_values(["False negatives", "Recall"], ascending=[True, False]).iloc[0]
    text = (
        f"On the held-out split, {compliant} "
        f"profiles are compliant and {misconfigured} "
        f"are misconfigured. A detector that called every profile compliant would already score "
        f"{majority:.0%} accuracy and would find none of the misconfigurations. "
        f"{best_accuracy['Model']} currently has the highest accuracy "
        f"({best_accuracy['Accuracy']:.3f}) but still misses "
        f"{int(best_accuracy['False negatives'])} misconfigured profiles. "
        f"{fewest_misses['Model']} misses the fewest ({int(fewest_misses['False negatives'])})."
    )
    if best_accuracy["Model"] != fewest_misses["Model"]:
        text += (
            " The model with the highest accuracy is therefore not the model that leaves "
            "the fewest missed threats."
        )
    else:
        text += (
            " On this run the same model leads both measures, but accuracy can still "
            "look strong while the minority class is only partly recovered. Recall and "
            "the false-negative count are the direct measures of missed threats."
        )
    return text


def compute_permutation_importance(
    model_name: str,
    frame: pd.DataFrame | None = None,
    n_repeats: int = 10,
    random_state: int = 42,
    n_jobs: int = 1,
) -> pd.DataFrame:
    """Permute original feature columns on the held-out test set.

    The drop in F1 is a global measure. It does not explain one prediction.
    """
    source = held_out_test() if frame is None else frame
    if "label" not in source.columns:
        raise ValueError("Permutation importance needs labels.")
    features = model_feature_frame(source)
    model = load_model(model_name)
    result = permutation_importance(
        model,
        features,
        source["label"].to_numpy(),
        scoring="f1",
        n_repeats=n_repeats,
        random_state=random_state,
        n_jobs=n_jobs,
    )
    table = pd.DataFrame(
        {
            "model": model_name,
            "feature": list(features.columns),
            "importance_mean": result.importances_mean,
            "importance_std": result.importances_std,
            "n_repeats": n_repeats,
            "dataset": "held_out_test",
        }
    )
    return table.sort_values("importance_mean", ascending=False).reset_index(drop=True)


def permutation_cache_path():
    return PROJECT_ROOT / "results" / "permutation_importance_test.csv"


def load_or_compute_permutation(model_name: str, n_repeats: int = 10) -> pd.DataFrame:
    """Read a cached held-out permutation result, or compute and store it."""
    path = permutation_cache_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.is_file():
        cached = pd.read_csv(path)
        subset = cached[
            (cached["model"] == model_name) & (cached["n_repeats"] == n_repeats)
        ]
        if not subset.empty:
            return subset.sort_values("importance_mean", ascending=False).reset_index(drop=True)
    computed = compute_permutation_importance(model_name, n_repeats=n_repeats)
    if path.is_file():
        existing = pd.read_csv(path)
        existing = existing[
            ~((existing["model"] == model_name) & (existing["n_repeats"] == n_repeats))
        ]
        computed = pd.concat([existing, computed], ignore_index=True)
    computed.to_csv(path, index=False)
    subset = computed[
        (computed["model"] == model_name) & (computed["n_repeats"] == n_repeats)
    ]
    return subset.sort_values("importance_mean", ascending=False).reset_index(drop=True)
