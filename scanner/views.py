from django.shortcuts import render, get_object_or_404, redirect
from django.views.decorators.http import require_POST
from urllib.parse import urlsplit

from .models import ScanHistory

from .threat_intel import get_openphish_feed
from .url_analysis import analyze_url
from .domain_analysis import analyze_domain
from .rdap_analysis import analyze_domain_age
from .ml_predictor import predict_url


def home(request):

    result = None
    submitted_url = ""
    status = None

    risk_score = None
    suspicious_features = []

    feed_status = None
    domain_info = None
    rdap_info = None

    # Machine Learning Results
    ml_result = None
    ml_confidence = None
    ml_phishing_probability = None
    ml_legitimate_probability = None

    # Combined Risk Assessment
    combined_score = None
    combined_verdict = None
    combined_status = None

    if request.method == "POST":

        submitted_url = request.POST.get("url", "").strip()

        candidate = submitted_url

        if "://" not in candidate:
            candidate = "https://" + candidate

        parsed_url = None
        hostname = None

        try:
            parsed_url = urlsplit(candidate)
            hostname = parsed_url.hostname

        except ValueError:
            pass

        # URL Validation
        if (
            parsed_url is None
            or parsed_url.scheme not in ["http", "https"]
            or not hostname
        ):

            result = "Please enter a valid website URL."
            status = "error"

        else:

            submitted_url = candidate

            # Layer 1: OpenPhish Threat Intelligence

            phishing_urls = get_openphish_feed()

            known_phishing = False

            if phishing_urls is None:

                feed_status = "OpenPhish database unavailable."

            else:

                feed_status = "OpenPhish database checked successfully."

                normalized_url = candidate.lower().rstrip("/")

                known_phishing = any(
                    item.lower().strip().rstrip("/") == normalized_url
                    for item in phishing_urls
                )

            # Layer 2: URL Structure Analysis

            analysis = analyze_url(candidate)

            risk_score = analysis["risk_score"]

            suspicious_features = analysis["suspicious_features"]

            # Layer 3: DNS and SSL Analysis

            domain_info = analyze_domain(hostname)

            # Layer 4: RDAP Domain Age Analysis

            rdap_info = analyze_domain_age(hostname)

            # Layer 5: Machine Learning Prediction

            ml_analysis = predict_url(candidate)

            ml_result = ml_analysis["prediction"]

            ml_confidence = ml_analysis["confidence"]

            ml_phishing_probability = (
                ml_analysis["phishing_probability"]
            )

            ml_legitimate_probability = (
                ml_analysis["legitimate_probability"]
            )

            # Combined Risk Assessment Engine

            if known_phishing:

                combined_score = 100

            else:

                combined_score = risk_score

                if ml_result == "Phishing":

                    if ml_confidence >= 80:
                        combined_score += 35

                    else:
                        combined_score += 15

                combined_score = min(combined_score, 100)

            # Final Security Verdict

            if combined_score >= 70:

                combined_verdict = "High Risk - Phishing Detected"

                combined_status = "danger"

            elif combined_score >= 30:

                combined_verdict = "Medium Risk - Suspicious Website"

                combined_status = "warning"

            else:

                combined_verdict = (
                    "Low Risk - No Major Threats Detected"
                )

                combined_status = "safe"

            # Final Result Message

            if known_phishing:

                result = (
                    "WARNING! This URL is listed as a known phishing URL."
                )

                status = "danger"

            elif combined_status == "danger":

                result = "High-risk phishing indicators detected."

                status = "danger"

            elif combined_status == "warning":

                result = "Suspicious URL detected. Exercise caution."

                status = "warning"

            else:

                result = (
                    "No major suspicious indicators detected. "
                    "This does NOT guarantee that the website is safe."
                )

                status = "safe"

            # Save Scan Result in MySQL

            ScanHistory.objects.create(
                url=candidate,
                risk_score=combined_score,
                verdict=combined_verdict,
                ml_prediction=ml_result,
                confidence=ml_confidence
            )

    # Send Results to HTML Template

    context = {

        "result": result,
        "submitted_url": submitted_url,
        "status": status,

        "risk_score": risk_score,
        "suspicious_features": suspicious_features,

        "feed_status": feed_status,
        "domain_info": domain_info,
        "rdap_info": rdap_info,

        # Machine Learning Results
        "ml_result": ml_result,
        "ml_confidence": ml_confidence,
        "ml_phishing_probability": ml_phishing_probability,
        "ml_legitimate_probability": ml_legitimate_probability,

        # Combined Risk Assessment
        "combined_score": combined_score,
        "combined_verdict": combined_verdict,
        "combined_status": combined_status,

    }

    return render(request, "scanner/home.html", context)


# Scan History Page

def scan_history(request):

    scans = ScanHistory.objects.all().order_by("-scanned_at")

    total_scans = ScanHistory.objects.count()

    low_risk = ScanHistory.objects.filter(
        risk_score__lt=30
    ).count()

    medium_risk = ScanHistory.objects.filter(
        risk_score__gte=30,
        risk_score__lt=70
    ).count()

    high_risk = ScanHistory.objects.filter(
        risk_score__gte=70
    ).count()

    context = {
        "scans": scans,
        "total_scans": total_scans,
        "low_risk": low_risk,
        "medium_risk": medium_risk,
        "high_risk": high_risk,
    }

    return render(request, "scanner/history.html", context)


# Delete Individual Scan

@require_POST
def delete_scan(request, scan_id):

    scan = get_object_or_404(ScanHistory, id=scan_id)

    scan.delete()

    return redirect("scan_history")