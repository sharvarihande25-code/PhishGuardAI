from django.db import models


class ScanHistory(models.Model):

    url = models.URLField(max_length=2048)

    risk_score = models.IntegerField(default=0)

    verdict = models.CharField(max_length=50)

    ml_prediction = models.CharField(max_length=50)

    confidence = models.FloatField(default=0.0)

    scanned_at = models.DateTimeField(auto_now_add=True)

    def __str__(self):
        return self.url