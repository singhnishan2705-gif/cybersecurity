    /*
=====================================================
CyberShield Dashboard
dashboard.js
=====================================================
*/

"use strict";

/* =====================================================
   Dashboard Initialization
===================================================== */

document.addEventListener("DOMContentLoaded", () => {

    console.log("CyberShield Dashboard Loaded");

    initializeDashboard();

});

/* =====================================================
   Initialize Dashboard
===================================================== */

function initializeDashboard() {

    updateClock();

    startClock();

    highlightActivePage();

}

/* =====================================================
   Live Clock
===================================================== */

function updateClock() {

    const clock = document.getElementById("dashboard-clock");

    if (!clock) {
        return;
    }

    const now = new Date();

    clock.textContent = now.toLocaleString();

}

function startClock() {

    setInterval(updateClock, 1000);

}
/* =====================================================
   Highlight Active Navigation Link
===================================================== */

function highlightActivePage() {

    const currentPath = window.location.pathname;

    const links = document.querySelectorAll("nav a");

    links.forEach((link) => {

        if (link.getAttribute("href") === currentPath) {

            link.classList.add("active");

        }

    });

}

/* =====================================================
   Table Search
===================================================== */

function filterTable(inputId, tableId) {

    const input = document.getElementById(inputId);

    const table = document.getElementById(tableId);

    if (!input || !table) {

        return;

    }

    const filter = input.value.toLowerCase();

    const rows = table.getElementsByTagName("tr");

    for (let i = 1; i < rows.length; i++) {

        const row = rows[i];

        const text = row.textContent.toLowerCase();

        row.style.display = text.includes(filter)
            ? ""
            : "none";

    }

}

/* =====================================================
   Auto Refresh
===================================================== */

function enableAutoRefresh(interval = 30000) {

    setInterval(() => {

        location.reload();

    }, interval);

}

/* =====================================================
   Notifications
===================================================== */

function showNotification(message, type = "info") {

    console.log(`[${type.toUpperCase()}] ${message}`);

}


/* =====================================================
   Export Report
===================================================== */

function exportReport(format) {

    if (format === "json") {

        window.location.href = "/export/json";

        return;

    }

    if (format === "csv") {

        window.location.href = "/export/csv";

    }

}

/* =====================================================
   Confirmation Dialog
===================================================== */

function confirmAction(message) {

    return window.confirm(message);

}

/* =====================================================
   Scroll To Top
===================================================== */

function scrollToTop() {

    window.scrollTo({

        top: 0,

        behavior: "smooth"

    });

}

/* =====================================================
   Dashboard Status
===================================================== */

function updateStatus() {

    console.log("Dashboard running normally.");

}

/* =====================================================
   Utility Functions
===================================================== */

function formatDate(date) {

    return new Date(date).toLocaleString();

}

function currentTimestamp() {

    return new Date().toISOString();

}

/* =====================================================
   Startup Tasks
===================================================== */


document.addEventListener("DOMContentLoaded", () => {

    updateStatus();

    console.log(

        "CyberShield Dashboard Ready"

    );

});

/* =====================================================
   Mouse Glow Effect
===================================================== */

document.addEventListener("DOMContentLoaded", () => {

    const glow = document.querySelector(".mouse-glow");

    if (!glow) {
        return;
    }

    document.addEventListener("mousemove", (event) => {

        glow.style.left = event.clientX + "px";

        glow.style.top = event.clientY + "px";

    });

});
/* =====================================================
        Animated KPI Counters
===================================================== */

function animateCounters() {

    const counters = document.querySelectorAll(".counter");

    counters.forEach(counter => {

        const target = Number(counter.dataset.target);

        let current = 0;

        const increment = Math.max(1, Math.ceil(target / 120));

        function update() {

            current += increment;

            if (current >= target) {

                counter.textContent = target.toLocaleString();

                return;

            }

            counter.textContent = current.toLocaleString();

            requestAnimationFrame(update);

        }

        update();

    });

}

document.addEventListener("DOMContentLoaded", () => {

    animateCounters();

});

/* =====================================================
        SERVICE STATUS SIMULATION
===================================================== */

function updateServices(){

    const dots=document.querySelectorAll(".status-dot");

    dots.forEach(dot=>{

        dot.classList.remove("online","warning");

        const random=Math.random();

        if(random<0.80){

            dot.classList.add("online");

        }

        else{

            dot.classList.add("warning");

        }

    });

}

document.addEventListener("DOMContentLoaded",()=>{

    updateServices();

    setInterval(updateServices,8000);

});




/* =====================================================
        LAST UPDATED
===================================================== */

function updateTimestamp(){

    const element=document.getElementById("lastUpdated");

    if(!element) return;

    element.innerHTML=new Date().toLocaleTimeString();

}

document.addEventListener("DOMContentLoaded",()=>{

    updateTimestamp();

    setInterval(updateTimestamp,1000);

});
