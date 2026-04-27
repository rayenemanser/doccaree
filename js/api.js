const API_BASE_URL = 'http://localhost:8000/api';

class ApiService {
    constructor() {
        this.token = localStorage.getItem('auth_token');
    }

    getHeaders() {
        const headers = {
            'Content-Type': 'application/json',
            'Accept': 'application/json'
        };
        if (this.token) {
            headers['Authorization'] = `Bearer ${this.token}`;
        }
        return headers;
    }

    async request(endpoint, options = {}) {
        const url = `${API_BASE_URL}${endpoint}`;
        const config = {
            ...options,
            headers: {
                ...this.getHeaders(),
                ...options.headers
            }
        };

        try {
            const response = await fetch(url, config);
            const data = await response.json();

            if (!response.ok) {
                throw new Error(data.message || 'حدث خطأ في الطلب');
            }

            return data;
        } catch (error) {
            console.error('API Error:', error);
            throw error;
        }
    }

    // ── Auth ─────────────────────────────────────────────────────────────────
    async register(userData) {
        return this.request('/register', {
            method: 'POST',
            body: JSON.stringify(userData)
        });
    }

    async login(credentials) {
        const response = await this.request('/login', {
            method: 'POST',
            body: JSON.stringify(credentials)
        });

        if (response.token) {
            this.token = response.token;
            localStorage.setItem('auth_token', response.token);
            localStorage.setItem('user', JSON.stringify(response.user));
        }

        return response;
    }

    async logout() {
        try {
            await this.request('/logout', { method: 'POST' });
        } finally {
            this.clearAuth();
        }
    }

    async checkAuth() {
        return this.request('/check-auth');
    }

    async getMe() {
        return this.request('/me');
    }

    clearAuth() {
        this.token = null;
        localStorage.removeItem('auth_token');
        localStorage.removeItem('user');
        localStorage.removeItem('user_role');
    }

    isAuthenticated() {
        return !!this.token;
    }

    getUser() {
        const user = localStorage.getItem('user');
        return user ? JSON.parse(user) : null;
    }

    // ── Doctors (Public) ───────────────────────────────────────────────────────
    async getDoctors(params = {}) {
        const queryString = new URLSearchParams(params).toString();
        return this.request(`/doctors${queryString ? '?' + queryString : ''}`);
    }

    async getDoctor(id) {
        return this.request(`/doctors/${id}`);
    }

    async getSpecialties() {
        return this.request('/doctors/specialties');
    }

    // ── Patient Appointments ───────────────────────────────────────────────────
    async getMyAppointments() {
        return this.request('/patient/appointments');
    }

    async bookAppointment(data) {
        return this.request('/patient/appointments', {
            method: 'POST',
            body: JSON.stringify(data)
        });
    }

    async cancelAppointment(id) {
        return this.request(`/patient/appointments/${id}/cancel`, {
            method: 'PUT'
        });
    }

    async getAvailableSlots(doctorId, date) {
        return this.request(`/patient/doctors/${doctorId}/slots?date=${date}`);
    }

    async reviewAppointment(id, reviewData) {
        return this.request(`/patient/appointments/${id}/review`, {
            method: 'POST',
            body: JSON.stringify(reviewData)
        });
    }

    // ── Patient Profile ───────────────────────────────────────────────────────
    async getPatientProfile() {
        return this.request('/patient/profile');
    }

    async updatePatientProfile(data) {
        return this.request('/patient/profile', {
            method: 'PUT',
            body: JSON.stringify(data)
        });
    }

    // ── Patient Medical Records ────────────────────────────────────────────────
    async getMyPrescriptions() {
        return this.request('/patient/prescriptions');
    }

    async getMyMedicalRecords() {
        return this.request('/patient/medical-records');
    }

    async getMyAllergies() {
        return this.request('/patient/allergies');
    }

    // ── Notifications ──────────────────────────────────────────────────────────
    async getNotifications() {
        return this.request('/notifications');
    }

    async getUnreadCount() {
        return this.request('/notifications/unread-count');
    }

    async markNotificationRead(id) {
        return this.request(`/notifications/${id}/read`, { method: 'PATCH' });
    }

    async markAllNotificationsRead() {
        return this.request('/notifications/read-all', { method: 'PATCH' });
    }

    // ── Doctor Routes ──────────────────────────────────────────────────────────
    async getDoctorDashboard() {
        return this.request('/doctor/dashboard');
    }

    async getDoctorAppointments() {
        return this.request('/doctor/appointments');
    }

    async confirmAppointment(id) {
        return this.request(`/doctor/appointments/${id}/confirm`, { method: 'PATCH' });
    }

    async cancelPatientAppointment(id) {
        return this.request(`/doctor/appointments/${id}/cancel`, { method: 'PATCH' });
    }

    async completeAppointment(id) {
        return this.request(`/doctor/appointments/${id}/complete`, { method: 'PATCH' });
    }

    // ── Medical Records (Doctor) ──────────────────────────────────────────────
    async createMedicalRecord(patientId, data) {
        return this.request(`/doctor/patients/${patientId}/records`, {
            method: 'POST',
            body: JSON.stringify(data)
        });
    }

    // ── Prescriptions ──────────────────────────────────────────────────────────
    async createPrescription(data) {
        return this.request('/doctor/prescriptions', {
            method: 'POST',
            body: JSON.stringify(data)
        });
    }
}

const api = new ApiService();
window.api = api;