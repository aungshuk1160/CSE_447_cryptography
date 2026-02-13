import hashlib
from django.http import HttpResponseForbidden

def generate_mac(ciphertext_string):
    # This secret should ideally be in your settings.py
    secret = "your-very-secure-lab-secret"
    combined = secret + str(ciphertext_string)
    return hashlib.sha256(combined.encode()).hexdigest()

def verify_integrity(ciphertext, stored_mac):
    return generate_mac(ciphertext) == stored_mac

def admin_required(view_func):
    def _wrapped_view(request, *args, **kwargs):
        # Check if user is authenticated and is a superuser/admin
        if request.user.is_authenticated and request.user.is_staff:
            return view_func(request, *args, **kwargs)
        return HttpResponseForbidden("You do not have permission to view this page.")
    return _wrapped_view

from django.urls import path
from . import views

urlpatterns = [
    path('register/', views.register_view, name='register'),
    path('login/', views.login_view, name='login'),
    path('profile/', views.profile_view, name='profile'),
    path('logout/', views.logout_view, name='logout'),
]