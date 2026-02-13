import hashlib
from django.shortcuts import render, redirect
from django.contrib import messages
from django.contrib.auth import authenticate, login
from django.contrib.auth.models import User
from django.http import HttpResponse
from .models import UserProfile
from .utils import generate_mac, verify_mac, KeyManager

# --- HELPER FUNCTIONS (RSA MATH FROM SCRATCH) ---

def rsa_encrypt(text, n, e):
    """Encodes string to hex, then performs c = m^e mod n"""
    m = int(text.encode("utf-8").hex(), 16)
    c = pow(m, e, n)
    return str(c)

def rsa_decrypt(ciphertext_str, n, d):
    """Performs m = c^d mod n, then decodes hex back to string"""
    c = int(ciphertext_str)
    m = pow(c, d, n)
    return bytes.fromhex(hex(m)[2:]).decode('utf-8')

# --- VIEWS ---

def register_view(request):
    if request.method == "POST":
        # ... (keep your RSA encryption and User.objects.create logic) ...

        # CHANGE THIS LINE:
        # From: return redirect('verify_otp')
        # To:
        messages.success(request, "Account created successfully!")
        return redirect('profile')

def login_view(request):
    if request.method == "POST":
        raw_username = request.POST.get('username')
        raw_password = request.POST.get('password')

        n, e = KeyManager.get_public_key()
        username_enc = rsa_encrypt(raw_username, n, e)

        user = authenticate(request, username=username_enc, password=raw_password)

        if user is not None:
            # CHANGE THIS: Log in immediately instead of redirecting to 2FA
            login(request, user) 
            return redirect('profile') 
        else:
            messages.error(request, "Invalid credentials.")
            
    return render(request, 'login.html')


def profile_view(request):
    if not request.user.is_authenticated:
        return redirect('login')

    try:
        profile = UserProfile.objects.get(user=request.user)
        n, d = KeyManager.get_private_key()

        # 1. Integrity Check (Requirement 10)
        # Verify that data hasn't been modified in the database
        if not verify_mac(profile.enc_username + profile.enc_email, profile.data_mac):
            return HttpResponse("CRITICAL ERROR: Data Tampering Detected!")

        # 2. Decrypt using RSA math
        readable_email = rsa_decrypt(profile.enc_email, n, d)
        readable_username = rsa_decrypt(profile.enc_username, n, d)

        return render(request, 'profile.html', {
            'email': readable_email, 
            'username': readable_username
        })

    except UserProfile.DoesNotExist:
        return HttpResponse("User profile not found.")

def logout_view(request):
    from django.contrib.auth import logout
    logout(request)
    return redirect('login')