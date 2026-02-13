from __future__ import annotations

from django.contrib import messages
from django.contrib.auth import authenticate, login, logout
from django.contrib.auth.decorators import login_required, user_passes_test
from django.contrib.auth.models import User
from django.http import HttpRequest, HttpResponse
from django.shortcuts import get_object_or_404, redirect, render

from .models import Post, UserKeys, UserProfile
from .security import sha256_hex, unwrap_keys_dict, wrap_keys_dict, generate_user_keys


def home(request: HttpRequest) -> HttpResponse:
    if request.user.is_authenticated:
        return redirect("dashboard")
    return render(request, "home.html")





def register_view(request: HttpRequest) -> HttpResponse:
    if request.method == "POST":
        raw_username = (request.POST.get("username") or "").strip()
        raw_email = (request.POST.get("email") or "").strip()
        raw_contact = (request.POST.get("contact") or "").strip()
        raw_password = request.POST.get("password") or ""

        if not raw_username or not raw_email or not raw_password:
            messages.error(request, "Username, email and password are required.")
            return redirect("register")

        username_hash = sha256_hex(raw_username.lower())
        email_hash = sha256_hex(raw_email.lower())

        if UserProfile.objects.filter(username_hash=username_hash).exists():
            messages.error(request, "That username is already registered.")
            return redirect("register")
        if UserProfile.objects.filter(email_hash=email_hash).exists():
            messages.error(request, "That email is already registered.")
            return redirect("register")

        # Keep AUTH_USER_MODEL.username non-PII (hash) for deterministic lookup.
        user = User.objects.create_user(username=username_hash, password=raw_password)

        public_dict, private_dict = generate_user_keys()
        keys = UserKeys(
            user=user,
            wrapped_public_keys=wrap_keys_dict(public_dict),
            wrapped_private_keys=wrap_keys_dict(private_dict),
        )
        keys.save()

        profile = UserProfile(user=user)
        profile.set_pii(username=raw_username, email=raw_email, contact=raw_contact, public_keys=public_dict)
        profile.save()

        messages.success(request, "Registration successful. Please log in.")
        return redirect("login")

    return render(request, "register.html")


def login_view(request: HttpRequest) -> HttpResponse:
    """Step 1: username + password"""
    if request.method == "POST":
        raw_username = (request.POST.get("username") or "").strip()
        raw_password = request.POST.get("password") or ""

        if not raw_username or not raw_password:
            messages.error(request, "Username and password are required.")
            return redirect("login")

        username_hash = sha256_hex(raw_username.lower())
        user = authenticate(request, username=username_hash, password=raw_password)
        if user is None:
            messages.error(request, "Invalid credentials.")
            return redirect("login")

        # Log in immediately (no two-step verification)
        login(request, user)
        return redirect("dashboard")

    return render(request, "login.html")


# two-step verification removed: users log in immediately after credential check


def _load_user_keys(user: User) -> tuple[dict, dict]:
    keys = UserKeys.objects.get(user=user)
    public = unwrap_keys_dict(keys.wrapped_public_keys)
    private = unwrap_keys_dict(keys.wrapped_private_keys)
    return public, private


@login_required
def dashboard(request: HttpRequest) -> HttpResponse:
    public, private = _load_user_keys(request.user)
    profile = UserProfile.objects.get(user=request.user)
    profile_plain = profile.get_plain(private_keys=private, public_keys=public)

    posts = Post.objects.filter(author=request.user).order_by("-created_at")
    post_cards = [p.get_content(private_keys=private, public_keys=public) | {"id": p.id, "created_at": p.created_at} for p in posts]

    return render(
        request,
        "dashboard.html",
        {
            "profile": profile,
            "username": profile_plain["username"],
            "email": profile_plain["email"],
            "contact": profile_plain["contact"],
            "posts": post_cards,
        },
    )


@login_required
def create_post(request: HttpRequest) -> HttpResponse:
    public, private = _load_user_keys(request.user)
    if request.method == "POST":
        title = (request.POST.get("title") or "").strip()
        body = (request.POST.get("body") or "").strip()
        if not title or not body:
            messages.error(request, "Title and body are required.")
            return redirect("create_post")
        post = Post(author=request.user)
        post.set_content(title=title, body=body, public_keys=public)
        post.save()
        return redirect("dashboard")
    return render(request, "create_post.html")


@login_required
def edit_post(request: HttpRequest, post_id: int) -> HttpResponse:
    public, private = _load_user_keys(request.user)
    post = get_object_or_404(Post, id=post_id, author=request.user)
    if request.method == "POST":
        title = (request.POST.get("title") or "").strip()
        body = (request.POST.get("body") or "").strip()
        if not title or not body:
            messages.error(request, "Title and body are required.")
            return redirect("edit_post", post_id=post.id)
        post.set_content(title=title, body=body, public_keys=public)
        post.save()
        return redirect("dashboard")

    plain = post.get_content(private_keys=private, public_keys=public)
    return render(request, "edit_post.html", {"post": post, "title": plain["title"], "body": plain["body"]})


@login_required
def logout_view(request: HttpRequest) -> HttpResponse:
    logout(request)
    return redirect("home")


def _is_admin(user: User) -> bool:
    return bool(user.is_staff or user.is_superuser)


@user_passes_test(_is_admin)
def admin_users(request: HttpRequest) -> HttpResponse:
    """Simple RBAC-protected view: admins can see all users (hashed usernames)."""
    users = User.objects.all().order_by("id")
    return render(request, "admin_users.html", {"users": users})
