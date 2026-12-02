import { initializeApp } from "https://www.gstatic.com/firebasejs/11.6.0/firebase-app.js";

import {
    getAuth,
    GoogleAuthProvider,
    signInWithPopup
} from "https://www.gstatic.com/firebasejs/11.6.0/firebase-auth.js";

// For Firebase JS SDK v7.20.0 and later, measurementId is optional
const firebaseConfig = {
  apiKey: "AIzaSyB16KMHJoJ2yBWtjTXT-39gv7NzHsojQSo",
  authDomain: "cybershield-ai-265a2.firebaseapp.com",
  projectId: "cybershield-ai-265a2",
  storageBucket: "cybershield-ai-265a2.firebasestorage.app",
  messagingSenderId: "561162393701",
  appId: "1:561162393701:web:28908494fe0fe390bf4e8c",
  measurementId: "G-Q556LZCE8K"
};

const app = initializeApp(firebaseConfig);
const auth = getAuth(app);
const provider = new GoogleAuthProvider();

const googleButton = document.querySelector(".google-login-button");

googleButton.addEventListener("click", async function () {

    googleButton.disabled = true;
    googleButton.textContent = "Connecting...";

    try {
        const result = await signInWithPopup(auth, provider);

        const rememberMe = document.getElementById("rememberMe");

        if (rememberMe && rememberMe.checked) {
            localStorage.setItem("cybershieldLoggedIn", "true");
        } else {
            sessionStorage.setItem("cybershieldLoggedIn", "true");
        }

        window.location.href = "dashboard.html";

    } catch (error) {
        alert("Google Sign-In failed: " + error.message);
        googleButton.disabled = false;
        googleButton.innerHTML = '<span>G</span> Continue with Google';
    }
});