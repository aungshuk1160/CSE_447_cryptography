from django.db import models
from django.contrib.auth.models import User

from django.http import HttpResponseForbidden

from django.contrib.auth.models import AbstractUser

class CustomUser(AbstractUser):
    is_admin = models.BooleanField(default=False)

def admin_only(view_func):
    def wrapper(request, *args, **kwargs):
        if request.user.is_authenticated and request.user.is_admin:
            return view_func(request, *args, **kwargs)
        return HttpResponseForbidden("Access Denied")
    return wrapper

class UserProfile(models.Model):
    user = models.OneToOneField(User, on_delete=models.CASCADE)
    # Encrypted data stored as strings
    encrypted_contact = models.TextField() 
    encrypted_email = models.TextField()
    mac_tag = models.CharField(max_length=256) # For integrity check

class Post(models.Model):
    author = models.ForeignKey(User, on_delete=models.CASCADE)
    encrypted_content = models.TextField()
    created_at = models.DateTimeField(auto_now_add=True)
    mac_tag = models.CharField(max_length=256)

# class UserProfile(models.Model):
#     user = models.OneToOneField(User, on_delete=models.CASCADE)
#     # TextField stores the RSA+ECC ciphertext as a string
#     encrypted_email = models.TextField() 
#     data_mac = models.CharField(max_length=256)

class UserProfile(models.Model):
    user = models.OneToOneField(User, on_delete=models.CASCADE)
    
    # These store the 'c' value (ciphertext) from your RSA math
    enc_username = models.TextField() 
    enc_email = models.TextField() 
    
    # This stores the HMAC to verify data integrity
    data_mac = models.CharField(max_length=256)

    from django.db import models
from django.contrib.auth.models import User

class UserProfile(models.Model):
    user = models.OneToOneField(User, on_姿勢e=models.CASCADE)
    # The RSA encrypted strings (Requirement 12)
    enc_username = models.TextField() 
    enc_email = models.TextField()
    # The Integrity MAC (Requirement 10)
    data_mac = models.CharField(max_length=64)
    
    # REMOVE any otp_code or is_verified fields here