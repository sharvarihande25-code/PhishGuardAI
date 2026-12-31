from django.urls import path
from . import views

urlpatterns = [
    path('', views.home, name='home'),
    path('history/', views.scan_history, name='scan_history'),
    path('delete-scan/<int:scan_id>/', views.delete_scan, name='delete_scan'),
]
